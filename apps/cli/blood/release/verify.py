"""Test the candidate through the real archive and installer, without publishing."""
import argparse
import hashlib
import json
import os
import platform
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from assets import check_archive, check_program, check_tools, version
from native import ROOT
from package import REPO, assemble

HOSTS = {
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
}


def install(source, target, tag, home, dist, env):
    binary = source / "vaultly"
    for program in (binary, source / "tests/vaultly-mcp", source / "vaultly-platform"):
        check_program(program.read_bytes(), target, cli=program == binary)
        if target.endswith("apple-darwin"):
            imports = subprocess.check_output(["nm", "-ju", program], text=True, timeout=30)
            if any(name.startswith("_os_sync_") for name in imports.splitlines()):
                raise ValueError("The program still requires macOS 15 address waits")
    report = json.loads((source / "vaultly.cdx.json").read_text())
    notices = (source / "THIRD-PARTY-NOTICES.txt").read_text()
    assemble(binary, target, tag, dist, report, notices, env)
    if check_archive(dist, target, tag) != notices:
        raise ValueError("Packaged notices differ")
    bindir = home / "bin"
    subprocess.run([ROOT.parent / "scripts/install-release.sh", tag], cwd=home, check=True, timeout=60,
                   env={**env, "VAULTLY_RELEASE_DIR": str(dist), "VAULTLY_BIN_DIR": str(bindir)})
    installed = bindir / "vaultly"
    if installed.read_bytes() != binary.read_bytes():
        raise ValueError("Installed binary differs")
    embedded = bindir / "vaultly-mcp"
    embedded.write_text(f'#!/bin/sh\nexec {shlex.quote(str(installed))} mcp "$@"\n')
    embedded.chmod(0o700)
    return installed, embedded


def exercise(args, cli, embedded, env):
    ref = args.reference / "vaultly"
    server = args.reference / "vaultly-mcp"
    tests = args.source / "tests"
    failed = []

    def compare(test, rust, blood, *extra):
        print("Checking", test, flush=True)
        try:
            subprocess.run([sys.executable, "-u", ROOT / f"{test}.py", rust, blood, *extra], cwd=ROOT,
                           env=env, check=True, timeout=900)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            print("Failed:", error, flush=True)
            failed.append(f"{test} ({blood.name})")

    compare("parity", ref, cli, tests / "snapshot-demo")
    compare("cli_parity", ref, cli)
    compare("desktop_parity", ref, cli)
    compare("mcp_parity", server, embedded)
    compare("migration_parity", server, embedded)
    compare("mcp_parity", server, tests / "vaultly-mcp")
    compare("demo_parity", ref, cli)
    compare("tui_parity", ref, cli)
    compare("broker_parity", ref, cli)
    for test in ("provider_parity", "deployment_parity"):
        compare(test, args.providers / "vaultly-mcp", tests / "sim-mcp")
        compare("cli_" + test, args.providers / "vaultly", tests / "sim-cli")
    if args.phone:
        subprocess.run(["node", REPO / "apps/web/scripts/browser/phone.mjs", tests / "phone-sim"],
                       cwd=ROOT, env=env, check=True, timeout=120)
    if failed:
        raise SystemExit("Failed comparisons: " + ", ".join(failed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Candidate with metadata and private probes")
    parser.add_argument("--reference", type=Path, required=True, help="Directory containing the Rust CLI and MCP")
    parser.add_argument("--providers", type=Path, required=True, help="Separate Rust build with test-hooks")
    parser.add_argument("--dist", type=Path, required=True, help="New output directory for passing archives")
    parser.add_argument("--phone", action="store_true", help="Include sandboxed Chrome with a virtual passkey")
    args = parser.parse_args()
    if not __debug__:
        parser.error("The parity tests require Python assertions")
    for key in ("source", "reference", "providers"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    if args.providers == args.reference:
        parser.error("Keep test-hooks separate from the reference")
    target = HOSTS[(platform.system(), platform.machine())]
    tag = "v" + version()
    dest = args.dist.absolute()
    if dest.exists():
        parser.error("Choose an unused output directory")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vl-test-") as tmp, tempfile.TemporaryDirectory(dir=dest.parent) as stage:
        home = Path(tmp).resolve()
        env = {"PATH": os.environ["PATH"], "HOME": str(home), "XDG_CONFIG_HOME": str(home),
               "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C", "PYTHONUTF8": "1",
               # /tmp is a link on macOS, and the project tests compare resolved paths.
               "TMPDIR": str(Path(tempfile.gettempdir()).resolve())}
        if "CHROME_BIN" in os.environ:
            env["CHROME_BIN"] = os.environ["CHROME_BIN"]
        dist = Path(stage) / "archive"
        cli, embedded = install(args.source, target, tag, home, dist, env)
        env["VAULTLY_BROKER_FIXTURE"] = str(args.source / "tests/broker-sim")
        exercise(args, cli, embedded, env)
        if target == "x86_64-unknown-linux-gnu":
            catalog = dist / f"vaultly-tools-{tag}.json"
            catalog.write_bytes(subprocess.check_output([cli, "capabilities", "--json"], cwd=home, env=env, timeout=15))
            check_tools(catalog)
        dist.rename(dest)
        print(target, tag, "passed", hashlib.sha256(cli.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
