"""Check the standalone Compose project offline, without reading a real .env file."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO / "apps/platform"
PACKAGES = ("apps/platform/blood", "apps/platform/native", "packages/wire")


def check(program, sdk, cli):
    rules = [line for line in (REPO / ".dockerignore").read_text().splitlines()
             if line and not line.startswith("#")]
    expected = ["**", "!LICENSE", "!workspace.blood", "!package.lock", "!scripts/blood/sdk.py",
                "!scripts/blood/sdk.sha256", "!scripts/blood/platform_build.blood", "!apps/platform/Dockerfile",
                *(f"!{name}/*.blood" for name in PACKAGES)]
    if rules != expected:
        raise ValueError("Review the Platform source build context before sending it to Docker")
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        original = base / "reference"
        original.mkdir()
        shutil.copyfile(ROOT / "docker-compose.yml", original / "docker-compose.yml")
        result = base / "blood"
        subprocess.run(["vaultly-release", "image", program.resolve(), "--sdk", sdk.resolve(), "--compose", result],
                       cwd=REPO, check=True, timeout=60)
        context = result / "image"
        if {p.name for p in result.iterdir()} != {"docker-compose.yml", "image"}:
            raise ValueError("Unexpected configuration or local state in project")
        allowed = {"Dockerfile", ".dockerignore", "vaultly-platform", "THIRD-PARTY-NOTICES.txt"}
        if {p.name for p in context.iterdir()} != allowed or any(p.is_symlink() for p in context.iterdir()):
            raise ValueError("Unexpected build input")
        if (context / "vaultly-platform").read_bytes() != program.read_bytes():
            raise ValueError("Compose executable differs from the tested candidate")

        def service(folder):
            (folder / ".env").touch(mode=0o600, exist_ok=False)
            data = subprocess.check_output(
                [*cli, "--project-name", "example", "config", "--format", "json",
                 "--no-env-resolution", "--no-path-resolution"], cwd=folder,
                env={"PATH": os.environ["PATH"], "HOME": directory}, timeout=30)
            return json.loads(data)

        reference, candidate = service(original), service(result)
        build = candidate["services"]["platform"]["build"]
        if Path(build["context"]) != Path("image"):
            raise ValueError("Build context must be separate from .env")
        original_build = reference["services"]["platform"]["build"]
        if Path(original_build["context"]) != Path("../..") or original_build["dockerfile"] != "apps/platform/Dockerfile":
            raise ValueError("Unexpected source Dockerfile")
        build["context"] = original_build["context"]
        build["dockerfile"] = original_build["dockerfile"]
        if reference != candidate:
            raise ValueError("Compose changed the Platform runtime")
        print("Verified the standalone Compose project and normalized service configuration")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--compose-bin", type=Path, help="Optional standalone Docker Compose v2 CLI")
    args = parser.parse_args()
    check(args.program, args.sdk, [args.compose_bin.resolve()] if args.compose_bin else ["docker", "compose"])
