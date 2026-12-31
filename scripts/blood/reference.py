"""Export the pinned pre-port Git tree to a new directory for offline comparisons."""
import argparse
import io
from pathlib import Path
import shutil
import subprocess
import tarfile


REVISION = "e0b3059f0d84661019805c1f89d274c2044fcc49"
HERE = Path(__file__).resolve().parent


def export_tree(destination):
    repo = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=HERE, text=True).strip()
    if subprocess.run(["git", "cat-file", "-e", REVISION + "^{commit}"], cwd=repo).returncode:
        raise SystemExit(f"Missing comparison commit {REVISION}. Fetch the repository history first.")
    data = subprocess.check_output(["git", "archive", "--format=tar", REVISION], cwd=repo)
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(destination, filter="data")
    print(f"Exported reference {REVISION} to {destination}", flush=True)


def prepare_harness(source, directory):
    # Instrument only a separate copy. Never link these tests or the provider
    # stand-ins into the reference used for public commands or disk comparisons.
    shutil.copytree(source / "apps/cli/rust", directory)
    cli = directory / "crates/vaultly/src"
    shutil.copyfile(HERE / "reference/clap.rs", cli / "blood_schema.rs")
    # Enable the test-only Clap exporter, give simulated tools a private home,
    # and point the documentation checks at the current Blood tree.
    subprocess.run(["patch", "-p1", "-F", "0", "-i", HERE / "reference/tests.patch"],
                   cwd=directory, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--harness", type=Path, help="New private workspace for parser and provider probes")
    args = parser.parse_args()
    export_tree(args.destination)
    if args.harness:
        prepare_harness(args.destination, args.harness)
