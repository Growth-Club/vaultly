"""Check Blood workspace coverage, generated data and documentation."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

from cli_version import version

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "apps/cli/blood"


def contents(root):
    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def check_workspace():
    # A missing workspace member can silently drop a whole package from
    # check, lint and test. Compare the checkout with the compiler's own map.
    paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
         "apps/*.blood", "packages/*.blood"], cwd=REPO, text=True,
    )
    sources = {name for name in paths.split("\0") if name and (REPO / name).is_file()
               and Path(name).name != "package.blood" and name != "apps/platform/Dockerfile.blood"}
    outline = json.loads(subprocess.check_output(
        ["blood", "map", "--frozen", "--json", "--outline", "--all", "--in", "apps", "--in", "packages"],
        cwd=REPO,
    ))
    missing = sources - {item["file"] for item in outline}
    if missing:
        raise ValueError("Missing from the Blood workspace map: " + ", ".join(sorted(missing)))
    print(f"Verified {len(sources)} Blood source files in the workspace map", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="Rust CLI with sibling vaultly-mcp")
    args = parser.parse_args()
    reference = args.reference.resolve(strict=True)
    check_workspace()
    work = reference.parents[1]
    source = work / "source"
    harness = work / "harness"

    def command(*args):
        return subprocess.check_output(args, cwd=harness, text=True)

    host, = [s.removeprefix("host: ") for s in command("rustc", "+stable", "-vV").splitlines()
             if s.startswith("host: ")]
    metadata = json.loads(command("cargo", "+stable", "metadata", "--locked", "--format-version=1",
                                  "--filter-platform", host))

    def crate(name):
        path, = [Path(p["manifest_path"]) for p in metadata["packages"] if p["name"] == name]
        return path.parent

    for kind, extra in [("cli", [harness]), ("contract", [reference]), ("mime", [crate("mime_guess")]),
                        ("phone", []), ("unicode", [crate("unicode-normalization")])]:
        subprocess.run([sys.executable, f"sync_{kind}.py", "--check", *extra], cwd=CLI, check=True)
        print(f"Verified {kind} data", flush=True)
    rust = source / "apps/cli/rust"
    expected = tomllib.loads((rust / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if version() != expected:
        raise ValueError("Blood and Rust report different CLI versions")
    platform = REPO / "apps/platform"
    expected = json.loads((platform / "package.json").read_text())["version"]
    if (tomllib.loads((source / "apps/platform/Cargo.toml").read_text())["package"]["version"] != expected or
            f'pub const VERSION: str = "{expected}"' not in (platform / "blood/model.blood").read_text()):
        raise ValueError("Platform versions differ")
    for directory in ("store-1.2.4", "store-v4-rustcrypto-0.10"):
        before = rust / "crates/vaultly-core/tests/fixtures" / directory
        after = CLI / "fixtures" / directory
        if not before.is_dir() or not after.is_dir() or contents(before) != contents(after):
            raise ValueError(f"Migration fixture differs from the reference in {directory}")
    print("Verified both historical migration fixtures", flush=True)
    subprocess.run(["cargo", "+stable", "test", "--locked", "-p", "vaultly", "--bin", "vaultly", "docs::"],
                   cwd=harness, check=True, env={**os.environ, "VAULTLY_SOURCE_TREE": str(REPO)})


if __name__ == "__main__":
    main()
