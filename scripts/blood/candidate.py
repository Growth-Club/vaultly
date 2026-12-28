"""Build a private release candidate and parity probes. Does not install or publish."""
import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

from cli_version import version

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "apps/cli/blood/release"
TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
           "x86_64-apple-darwin", "aarch64-apple-darwin"]


def run(*cmd):
    subprocess.run(cmd, cwd=ROOT, check=True)


def prepare(sdk):
    compiler = sdk / "blood"
    version, = re.findall(r'toolchain:\s*"([0-9.]+)"', (ROOT / "workspace.blood").read_text())
    reported = subprocess.check_output([compiler, "--version"], text=True, stderr=subprocess.STDOUT)
    if reported.split()[:2] != ["blood", version]:
        raise ValueError("Wrong Blood compiler version")
    os.environ["PATH"] = str(sdk) + os.pathsep + os.environ["PATH"]
    os.environ["GIT_TERMINAL_PROMPT"] = "0"
    lock = ROOT / "package.lock"
    before = lock.read_bytes()
    # A clean SDK must populate the package store first. Refuse any
    # resolution drift before allowing the compiler to build a target.
    run(compiler, "pkg", "fetch")
    if before != lock.read_bytes():
        raise ValueError("The Blood lock changed during fetch")
    run(compiler, "pkg", "fetch", "--frozen")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True, help="Unused private build directory")
    parser.add_argument("--cache", type=Path, help="Checksummed public sources and sysroot packages")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--cli-only", action="store_true", help="Build just the source installer payload")
    parser.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 1))
    args = parser.parse_args()
    if not shutil.which(args.cc) or args.jobs < 1:
        parser.error("Select an installed Clang compiler and at least one build job")
    if args.target.endswith("darwin") != (platform.system() == "Darwin"):
        parser.error("Use a Linux host for Linux builds and a Mac with Xcode for macOS builds")
    work = args.workspace.resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    out, prefix = work / "candidate", work / "native"
    sdk = args.sdk.resolve()
    os.environ["BLOOD_CC"] = shutil.which(args.cc)
    prepare(sdk)
    cache = args.cache.resolve() if args.cache else work / "downloads"
    native = [args.target, "-j", str(args.jobs), "--cc", args.cc]
    if args.target.endswith("linux-gnu"):
        sysroot = work / "sysroot"
        run(sys.executable, BUILD / "sysroot.py", args.target, "--sysroot", sysroot, "--cache", cache)
        native.extend(["--sysroot", sysroot])
    if not args.cli_only:
        run(sys.executable, BUILD / "build.py", *native, "--entry", "native", "-o", out / "vaultly-platform")
    native.extend(["--prefix", prefix])
    run(sys.executable, BUILD / "native.py", *native, "--cache", cache)
    run(sys.executable, BUILD / "build.py", *native, "--entry", "vaultly", "-o", out / "vaultly")
    if not args.cli_only:
        run(sys.executable, BUILD / "build.py", *native, "--entry", "benchmark", "-o", out / "vaultly-bench")
        run(sys.executable, BUILD / "probes.py", *native, "--out", out / "tests")
    run(sys.executable, BUILD / "package.py", out / "vaultly", args.target, "v" + version(), out,
        "--prefix", prefix, "--sdk", sdk, "--prepare-only")
    if not args.cli_only:
        print(f"Private candidate ready at {out}. Only publish files from a passing verify.py output.")


if __name__ == "__main__":
    main()
