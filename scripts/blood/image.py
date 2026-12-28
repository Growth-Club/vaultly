"""Assemble a minimal local Docker build context and optionally exercise it."""
import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path

import benchmarks
from platform_build import notices

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO / "apps/platform"
SOURCE_BUILD = "    build:\n      context: ../..\n      dockerfile: apps/platform/Dockerfile\n"


def prepare(program, sdk, output):
    # Ensure both images have the same runtime, uid, volume and healthcheck.
    baseline = (ROOT / "Dockerfile").read_text()
    portable = (ROOT / "Dockerfile.blood").read_text()
    if baseline.split("# Run as an unprivileged user.")[-1] != portable.split("# Run as an unprivileged user.")[-1]:
        raise ValueError("The two Platform images have different runtime settings")
    base, = re.findall(r"^FROM debian:\S+@sha256:[0-9a-f]{64}$", portable, re.M)
    if re.findall(r"^FROM .+$", baseline, re.M) != [base + " AS builder", base]:
        raise ValueError("The Platform container images must share the same pinned base")
    output.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(program, output / "vaultly-platform")
    (output / "vaultly-platform").chmod(0o755)
    (output / "THIRD-PARTY-NOTICES.txt").write_text(notices(sdk))


def compose(program, sdk, output):
    """Stage the same service with its environment and storage outside the build context."""
    source = (ROOT / "docker-compose.yml").read_text()
    if source.count(SOURCE_BUILD) != 1:
        raise ValueError("Review the new Platform build configuration")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    context = output / "image"
    prepare(program, sdk, context)
    shutil.copyfile(ROOT / "Dockerfile.blood", context / "Dockerfile")
    (context / ".dockerignore").write_text("*\n!vaultly-platform\n!THIRD-PARTY-NOTICES.txt\n")
    (output / "docker-compose.yml").write_text(source.replace(SOURCE_BUILD, "    build: ./image\n"))
    return context


def exercise(context, candidate=None):
    # Only the program and its notices are copied into the image.
    name = f"vaultly-platform:blood-check-{os.getpid()}"
    subprocess.run(["docker", "build", "--network", "none", "-t", name,
                    "-f", ROOT / "Dockerfile.blood", context], cwd=ROOT, check=True)
    try:
        subprocess.run(["sh", "scripts/ci-image-smoke.sh", name], cwd=ROOT, check=True)
        subprocess.run(["node", "--experimental-sqlite", "scripts/contract-test.mjs", "image", name],
                       cwd=ROOT, check=True)
        if candidate:
            benchmarks.run(candidate, image=name, platform_only=True)
    finally:
        subprocess.run(["docker", "image", "rm", name], cwd=ROOT, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("--sdk", type=Path, required=True)
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--context", type=Path, help="New directory for the two image inputs")
    output.add_argument("--compose", type=Path, help="New standalone Docker Compose project")
    parser.add_argument("--test", action="store_true", help="Build and verify with local Docker")
    parser.add_argument("--benchmark", action="store_true", help="Run B10 on the same local image")
    args = parser.parse_args()
    if args.benchmark and not args.test:
        parser.error("--benchmark requires --test")
    if args.compose:
        context = compose(args.program, args.sdk, args.compose)
    else:
        context = args.context
        prepare(args.program, args.sdk, context)
    if args.test:
        exercise(context.resolve(), args.program.parent if args.benchmark else None)
