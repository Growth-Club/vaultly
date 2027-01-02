"""Compare offline outputs and exit status with the Rust reference binary."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile


def invocation(exe):
    # An optional Linux ARM64 test run uses the actual guest ELF throughout,
    # including tests that inspect a simulator before allowing any requests.
    # Native release verification deliberately never sets this variable.
    root = os.environ.get("VAULTLY_TEST_AARCH64_SYSROOT")
    if root:
        with Path(exe).open("rb") as program:
            head = program.read(20)
        if head.startswith(b"\x7fELF\x02\x01") and head[18:] == b"\xb7\x00":
            emulator = shutil.which("qemu-aarch64")
            if not emulator or not (Path(root) / "lib/ld-linux-aarch64.so.1").is_file():
                raise ValueError("Missing QEMU or ARM64 runtime")
            return [emulator, "-L", root, exe]
    return [exe]


def reference_completion(script):
    """Remove only the candidate's new options before comparing with the pinned release."""
    lines = script.splitlines(keepends=True)
    for flag, previous, help_text in [
        ("schemas", "verify", "Export the full MCP input and output schemas as JSON"),
        ("practice", "step", "Try four review questions in a terminal without a store or provider"),
    ]:
        additions = [line for line in lines if f"--{flag}" in line or f" -l {flag} " in line]
        if len(additions) != 1:
            raise AssertionError(f"Expected one {flag} completion")
        added = additions[0]
        bash = f"--{previous} --{flag} --no-color"
        if bash in added:
            lines[lines.index(added)] = added.replace(bash, f"--{previous} --no-color")
        elif help_text in added:
            lines.remove(added)
        else:
            raise AssertionError(f"Unexpected {flag} completion")
    return "".join(lines)


def compare(ref, port, home, *args):
    def invoke(binary):
        result = subprocess.run([*invocation(binary), *args], cwd=home, env={"HOME": home, "NO_COLOR": "1"},
                                capture_output=True, text=True, timeout=15)
        return result.returncode, result.stdout, result.stderr

    expected = invoke(ref)
    actual = invoke(port)
    if expected != actual:
        raise AssertionError(f"{args}: outputs differ, statuses {expected[0]} and {actual[0]}")
    code, output, _ = actual
    return code, json.loads(output) if "--json" in args and output else output


def test(ref, port, home):
    def capabilities(*args):
        return compare(ref, port, home, "capabilities", *args)

    compare(ref, port, home, "version")
    compare(ref, port, home, "--version")
    capabilities()
    capabilities("--quiet")
    capabilities("--no-color")
    capabilities("--markdown")
    status, document = capabilities("--json")
    assert status == 0
    fingerprint = document["fingerprint"]
    assert capabilities("--verify", fingerprint)[0] == 0
    assert capabilities("--verify", fingerprint[7:].upper(), "--json")[0] == 0
    assert capabilities("--verify", "0" * 64)[0] == 1
    path = home / "tools.json"

    def saved(doc, code):
        path.write_text(json.dumps(doc))
        assert capabilities("--verify", path, "--json")[0] == code

    document["tools"].reverse()
    saved(document, 0)
    document["tools"].pop()
    saved(document, 2)
    del document["fingerprint"]
    saved(document, 1)
    document["tools"].append(document["tools"][0])
    saved(document, 2)
    saved({"result": {"tools": [{"name": "vault_keys", "inputSchema": {"type": "object"}},
                                {"name": "local", "inputSchema": {}}]}}, 1)
    assert capabilities("--verify", path)[0] == 1
    saved({"fingerprint": None, "result": {"tools": []}}, 1)
    for malformed in ({}, {"tools": [None]}, [{"inputSchema": {}}], [{"tool": "old"}],
                      [{"tool": "old", "fingerprint": "invalid"}], {"tools": [], "fingerprint": "edited"}):
        saved(malformed, 2)
    for data in (b"{", b"\xff", b'{"tools":[]} trailing'):
        path.write_bytes(data)
        assert capabilities("--verify", path)[0] == 2
    path.write_bytes(b"[]" + b" " * (8388608 - 2))
    assert capabilities("--verify", path, "--json")[0] == 1
    with path.open("ab") as file:
        file.write(b" ")
    assert capabilities("--verify", path)[0] == 2
    if sys.platform != "win32":
        link = home / "linked.json"
        link.symlink_to(path)
        assert capabilities("--verify", link)[0] == 2
        assert capabilities("--verify", home)[0] == 2
        assert capabilities("--verify", path / "file")[0] == 2
    path.unlink()
    assert capabilities("--verify", path)[0] == 2


def test_demo(port, home):
    def request(method, **params):
        return {"jsonrpc": "2.0", "id": method, "method": method, "params": params}

    messages = [
        request("initialize", protocolVersion="2025-06-18"),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        request("tools/list"),
        request("tools/call", name="vault_list"),
        request("tools/call", name="vault_keys", arguments={"vaultName": "acme"}),
        request("tools/call", name="vault_meta", arguments={"vaultName": "acme"}),
        request("tools/call", name="vault_history", arguments={"vaultName": "acme", "key": "DEMO_KEY"}),
        request("tools/call", name="vault_add", arguments={}),
    ]
    wire = "\n".join(map(json.dumps, messages)) + "\n"
    wire += "x" * (16 * 1024 * 1024 + 1) + "\n" + json.dumps(request("ping"))
    process = subprocess.run(invocation(port), input=wire, capture_output=True,
                             cwd=home, env={"HOME": home}, text=True, check=True, timeout=20)
    replies = [json.loads(line) for line in process.stdout.splitlines()]
    hello, catalog, listed, keys, meta, history, denied, oversized, ping = replies
    assert hello["result"]["protocolVersion"] == "2025-06-18"
    assert {t["name"] for t in catalog["result"]["tools"]} == {
        "vault_list", "vault_keys", "vault_meta", "vault_history",
    }
    assert listed["result"]["structuredContent"]["vaults"] == ["acme"]
    assert keys["result"]["structuredContent"]["keys"][0]["key"] == "DEMO_KEY"
    assert meta["result"]["structuredContent"]["keys"] == ["DEMO_KEY"]
    assert history["result"]["structuredContent"]["versions"][0]["version"] == 0
    for reply in (listed, keys, meta, history):
        content = reply["result"]
        assert json.loads(content["content"][0]["text"]) == content["structuredContent"]
        assert '"value"' not in content["content"][0]["text"]
    assert denied["error"]["code"] == -32602
    assert oversized["error"]["code"] == -32600
    assert ping["result"] == {}

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp))
        if len(sys.argv) > 3:
            test_demo(Path(sys.argv[3]).resolve(), Path(tmp))
    print("Offline parity passed")
