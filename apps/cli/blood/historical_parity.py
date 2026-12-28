"""Check both published synthetic stores using temporary MCP sessions."""
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile

from mcp_parity import assert_private, call, compare, exchange, normalize, verify_audit

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def examples(reference):
    # These static test inputs belong to the two synthetic fixtures committed
    # with the reference. Never consult a user's environment or keychain.
    core = reference / "source/apps/cli/rust/crates/vaultly-core"
    first = (core / "tests/upgrade.rs").read_text()
    second = (core / "src/vault.rs").read_text()
    example, = re.findall(r'engine\.unlock\("([^"]+)"\)\.unwrap\(\)', first)
    yield "store-1.2.4", example
    example, = re.findall(r'const FIXTURE_PASSWORD: &str = "([^"]+)";', second)
    yield "store-v4-rustcrypto-0.10", example


def reopen(name, example, writer, reader):
    with tempfile.TemporaryDirectory(prefix="vaultly-historical-") as directory:
        home = Path(directory)
        root = home / "store"
        source = FIXTURES / name
        if not source.is_dir() or source.is_symlink() or any(p.is_symlink() for p in source.rglob("*")):
            raise ValueError("Expected a synthetic fixture directory")
        shutil.copytree(source, root)
        for path in [root, *root.rglob("*")]:
            path.chmod(0o700 if path.is_dir() else 0o600)
        env = {"HOME": directory, "VAULTLY_DIR": str(root), "NO_COLOR": "1",
               "VAULTLY_MASTER_PASSWORD": example}
        names = sorted(p.stem for p in (root / "vaults").glob("*.vault"))
        assert len(names) == 2
        history, = (root / "history").glob("*.vault")
        target = history.stem
        assert target in names
        marker = secrets.token_hex(24)
        key = "FIXTURE_ROUND_TRIP"

        def invoke(exe, requests):
            replies = exchange(exe, home, env, requests, [marker])
            assert len(replies) == len(requests)
            for reply in replies:
                result = reply.get("result", {})
                assert "structuredContent" in result and not result.get("isError")
            verify_audit(env)
            return [r["result"]["structuredContent"] for r in replies]

        listing = [call(i, "vault_keys", {"vaultName": vault}) for i, vault in enumerate(names)]
        listing.append(call(2, "vault_trash_list", {"vaultName": target}))
        initial = invoke(writer, listing)
        existing = [row["key"] for row in initial[names.index(target)]["keys"]]
        assert existing and key not in existing
        reads = [call(i, "vault_history", {"vaultName": target, "key": k}) for i, k in enumerate(existing)]
        old = invoke(reader, reads)
        assert any(row["versions"] for row in old)
        written = invoke(writer, [call(0, "vault_add", {"vaultName": target, "key": key, "value": marker})])
        reopened = invoke(reader, listing)
        after = [row["key"] for row in reopened[names.index(target)]["keys"]]
        assert sorted(after) == sorted([*existing, key])
        assert initial[-1] == reopened[-1]
        assert invoke(reader, reads) == old
        for path in root.rglob("*"):
            if path.is_file():
                assert_private(path.read_bytes(), [marker, example])
        return normalize(initial + old + written + reopened, str(root))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Historical store comparisons require Python assertions")
    reference, candidate = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    server = reference / "standard/vaultly-mcp"
    for name, example in examples(reference):
        compare(reopen(name, example, server, candidate), reopen(name, example, candidate, server),
                f"Historical {name} in both directions")
