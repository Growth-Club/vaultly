"""Extract a minimal Debian 12 Linux sysroot. Never install packages on the host."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

LOCK = Path(__file__).with_name("bookworm.lock.json")
# Hashes and paths from the Debian archive's signed 2026-07-11 bookworm
# indexes. The dated mirror remains usable when the live pool rotates.
MIRRORS = ("https://deb.debian.org/debian", "https://snapshot.debian.org/archive/debian/20260712T000000Z")


def check(path, digest):
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != digest:
            raise ValueError(f"Checksum failed for {path}")


def package(cache, item):
    dest = cache / Path(item["file"]).name
    if not dest.is_file():
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            for mirror in MIRRORS:
                part = Path(tmp) / dest.name
                result = subprocess.run(["curl", "--proto", "=https", "--proto-redir", "=https",
                                         "-fsSL", "--retry", "2", f'{mirror}/{item["file"]}', "-o", part])
                if not result.returncode:
                    check(part, item["sha256"])
                    part.replace(dest)
                    break
            else:
                raise RuntimeError(f"Unable to download {dest.name}")
    check(dest, item["sha256"])
    return dest


def extract(target, root, cache):
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise ValueError("Select an empty sysroot directory")
    cache.mkdir(parents=True, exist_ok=True)
    arch = target.split("-")[0]
    for item in json.loads(LOCK.read_text()):
        if item["arch"] == arch:
            archive = package(cache, item)
            subprocess.run(["dpkg-deb", "-x", archive, root], check=True)
    # The amd64 loader is an absolute symlink in the package. Resolving
    # it against the host mixes two incompatible versions of glibc.
    if arch == "x86_64":
        loader = root / "lib64/ld-linux-x86-64.so.2"
        expected = "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
        if os.readlink(loader) != expected:
            raise ValueError("Unexpected loader path")
        loader.unlink()
        loader.symlink_to(".." + expected)
    else:
        loader = root / "lib/ld-linux-aarch64.so.1"
    if not loader.resolve(strict=True).is_relative_to(root.resolve()):
        raise ValueError("The dynamic loader points outside the target sysroot")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"))
    parser.add_argument("--sysroot", required=True, type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    args = parser.parse_args()
    extract(args.target, args.sysroot, args.cache)
