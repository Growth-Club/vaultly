"""Build the native Platform from the three packages in its Docker context."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
PACKAGES = ("apps/platform/blood", "apps/platform/native", "packages/wire")


def notices(sdk):
    files = [REPO / "LICENSE", *(sdk / name for name in
             ("LICENSE", "THIRD-PARTY-NOTICES.md", "UNICODE-LICENSE.txt"))]
    return "\n".join(f"{path.name}\n{path.read_text().rstrip()}\n" for path in files)


def build(sdk, output):
    # Blood validates all members, including unrelated executables. Preserve the
    # original compiler pin and grants while selecting just the native packages.
    workspace = (REPO / "workspace.blood").read_text()
    members, = re.finditer(r"members:\s*\[([^\]]*)\]", workspace)
    available = re.findall(r'"([^"]+)"', members[1])
    if not all(available.count(name) == 1 for name in PACKAGES):
        raise ValueError("The Platform packages must be workspace members")
    selection = "\n".join(f'        "{name}"' for name in PACKAGES)
    subset = workspace[:members.start(1)] + "\n" + selection + "\n    " + workspace[members.end(1):]
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "workspace.blood").write_text(subset)
        lock = root / "package.lock"
        shutil.copyfile(REPO / "package.lock", lock)
        for name in PACKAGES:
            (root / name).mkdir(parents=True)
            for source in (REPO / name).glob("*.blood"):
                shutil.copyfile(source, root / name / source.name)
        compiler = sdk / "blood"
        subprocess.run([compiler, "pkg", "fetch"], cwd=root, check=True)
        if lock.read_bytes() != (REPO / "package.lock").read_bytes():
            raise ValueError("The Blood lock changed during fetch")
        subprocess.run([compiler, "pkg", "fetch", "--frozen"], cwd=root, check=True)
        subprocess.run([compiler, "build", "native.main", "--release", "--frozen",
                        "-o", output / "vaultly-platform"], cwd=root, check=True)
    (output / "THIRD-PARTY-NOTICES.txt").write_text(notices(sdk))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdk", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.sdk.resolve(), args.output.resolve())
