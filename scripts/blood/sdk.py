"""Install the workspace's pinned Blood SDK into an empty private directory."""
import argparse
import hashlib
import platform
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def install(dest, cache):
    machine = (platform.system(), platform.machine())
    host = {("Linux", "x86_64"): "linux-x86_64",
            ("Linux", "aarch64"): "linux-arm64",
            ("Darwin", "arm64"): "macos-arm64"}.get(machine)
    if not host:
        raise SystemExit(f"Blood compiler unavailable for {machine}. Build Intel Mac targets on Apple Silicon.")
    manifest = (ROOT / "workspace.blood").read_text()
    version, = re.findall(r'^\s*toolchain:\s*"(\d+\.\d+\.\d+)"', manifest, re.MULTILINE)
    name = f"blood-{version}-{host}.tar.gz"
    hashes = {item: sha for sha, item in (line.split() for line in (HERE / "sdk.sha256").read_text().splitlines())}
    if name not in hashes:
        raise SystemExit(f"Missing SDK hash for {name}")
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise SystemExit(f"Choose an empty SDK directory. {dest} is in use.")
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / name
    if not archive.exists():
        url = f"https://github.com/anomalyco/blood/releases/download/v{version}/{name}"
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            target = Path(tmp) / name
            subprocess.run(["curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                            "--retry", "3", url, "-o", target], check=True)
            target.replace(archive)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != hashes[name]:
            raise SystemExit(f"Checksum failed for {archive}")
        stream.seek(0)
        with tarfile.open(fileobj=stream) as sdk:
            sdk.extractall(dest, filter="data")
    if not (dest / "std-store/sysroot.k2").is_file():
        raise SystemExit("Missing standard library")
    reported = subprocess.check_output([dest / "blood", "--version"], text=True, stderr=subprocess.STDOUT)
    if reported.split()[:2] != ["blood", version]:
        raise SystemExit("Unexpected compiler version")
    print(reported.strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cache", type=Path)
    args = parser.parse_args()
    install(args.directory.resolve(), args.cache or args.directory.resolve().parent / "downloads")
