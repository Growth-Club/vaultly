"""Read-only agent sessions exercise implicit upgrades and journal recovery."""
from pathlib import Path
import hashlib
import json
import secrets
import shutil
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mcp_parity import assert_private, call, compare, encode, exchange, fresh_store, normalize, verify_audit


def legacy_store(home, version):
    root = home / "store"
    root.mkdir(mode=0o700)
    password = secrets.token_hex(32)
    salt = secrets.token_bytes(32)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
    private = [secrets.token_hex(24) for _ in range(4)]
    stamp = "2026-04-01T00:00:00.000Z"

    def encrypt(name, raw):
        iv = secrets.token_bytes(16)
        aad = b"vaultly/v3/" + name if version == 3 else b""
        blob = AESGCM(key).encrypt(iv, raw, aad)
        return {"iv": iv.hex(), "authTag": blob[-16:].hex(),
                "ciphertext" if name == b"verifier" else "data": blob[:-16].hex()}

    def entry(index):
        return {"value": private[index], "createdAt": stamp, "updatedAt": stamp}

    config = {"version": version, "salt": salt.hex(), "verifier": encrypt(b"verifier", b"vaultly-ok"),
              "createdAt": stamp, "autoLockMinutes": 9}
    (root / "config.json").write_bytes(encode(config))
    contents = {
        "vaults": ("vault", {"OLD": private[0], "RECENT": entry(1)}),
        "history": ("history", {"RECENT": [entry(2)]}),
        "trash": ("trash", {"GONE": [{"key": "GONE", "entry": entry(3), "deletedAt": stamp}]}),
    }
    for folder, (domain, values) in contents.items():
        path = root / folder
        path.mkdir(mode=0o700)
        doc = {"version": version, **encrypt((domain + "/app").encode(), encode(values)), "updatedAt": stamp}
        (path / "app.vault").write_bytes(encode(doc))
    env = {"HOME": str(home), "VAULTLY_DIR": str(root), "NO_COLOR": "1", "VAULTLY_MASTER_PASSWORD": password}
    return env, private


def migrated(writer, reader, version):
    with tempfile.TemporaryDirectory(prefix="vaultly-legacy-") as temp:
        home = Path(temp)
        env, private = legacy_store(home, version)
        root = home / "store"
        args = {"vaultName": "app"}
        rows = [call(1, "vault_keys", args), call(2, "vault_history", {**args, "key": "RECENT"}),
                call(3, "vault_trash_list", args)]
        responses = []
        for exe in (writer, reader):
            result = exchange(exe, home, env, rows, private)
            assert len(result) == len(rows)
            for row in result:
                assert "structuredContent" in row["result"] and not row["result"].get("isError")
            assert len(result[0]["result"]["structuredContent"]["keys"]) == 2
            assert len(result[1]["result"]["structuredContent"]["versions"]) == 1
            responses.extend(result)
            verify_audit(env)
            cfg = json.loads((root / "config.json").read_bytes())
            assert cfg["version"] == 4 and cfg["autoLockMinutes"] == 9
            assert set(cfg["vaultSet"]["entries"]) == {"vault/app", "history/app", "trash/app"}
            assert not list(root.glob(".rekey-backup-*"))
            for file in root.rglob("*"):
                if file.is_file():
                    assert_private(file.read_bytes(), [*private, env["VAULTLY_MASTER_PASSWORD"]])
        return normalize(responses, str(root))


def interrupted(writer, reader, kind):
    with tempfile.TemporaryDirectory(prefix="vaultly-recovery-") as temp:
        home = Path(temp)
        env = fresh_store(home)
        root = home / "store"
        private = [secrets.token_urlsafe(31) for _ in range(2)]
        args = {"vaultName": "app", "key": "EXAMPLE"}
        rows = [call(i, "vault_add", {**args, "value": val}) for i, val in enumerate(private)]
        replies = exchange(writer, home, env, rows, private)
        assert all("structuredContent" in reply["result"] for reply in replies)
        verify_audit(env)
        cfg = json.loads((root / "config.json").read_bytes())
        generation_id = hashlib.sha256(cfg["salt"].encode() + b"\n" + encode(cfg["verifier"])).hexdigest()
        point = root / ("." + kind + "-backup-fixture")
        point.mkdir(mode=0o700)
        shutil.copyfile(root / "config.json", point / "config.json")
        (point / "generation").write_text(generation_id)
        (point / "agent-policy.json.mac.absent").touch()
        original = (root / "vaults/app.vault").read_bytes()
        if kind == "restore":
            (point / "vaults").mkdir()
            (point / "vaults/app.vault").write_bytes(original)
            body = "vaultly-restore-manifest v2\nsaved app.vault\ntarget app.vault\ntarget partial.vault\n"
            (point / "manifest.txt").write_text(body + f"end 3 {hashlib.sha256(body.encode()).hexdigest()}\n")
        else:
            (point / "executable-pins.json.absent").touch()
            for folder in ("vaults", "history", "trash"):
                (root / folder).mkdir(mode=0o700, exist_ok=True)
                shutil.copytree(root / folder, point / folder)
        (point / "state").write_text("in_progress\n")
        (root / "vaults/app.vault").write_bytes(b"")
        (root / "vaults/partial.vault").write_bytes(b"")
        rows = [call(0, "vault_keys", {"vaultName": "app"}), call(1, "vault_history", args)]
        answers = exchange(reader, home, env, rows, private)
        assert not point.exists() and not (root / "vaults/partial.vault").exists()
        assert (root / "vaults/app.vault").read_bytes() == original
        assert len(answers[1]["result"]["structuredContent"]["versions"]) == 1
        assert b'"RECOVERY"' in (root / "audit.log").read_bytes()
        verify_audit(env)
        assert answers == exchange(writer, home, env, rows, private)
        verify_audit(env)
        return normalize(answers, str(root))
if __name__ == "__main__":
    rust, blood = [Path(name).resolve(strict=True) for name in sys.argv[1:]]
    for version in [1, 2, 3]:
        compare(migrated(rust, blood, version), migrated(blood, rust, version), f"format {version} upgrade")
    for kind in ["rekey", "restore"]:
        compare(interrupted(rust, blood, kind), interrupted(blood, rust, kind), "interrupted " + kind)
