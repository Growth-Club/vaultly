#!/usr/bin/env python3
"""Write the CycloneDX bill of materials of the `vaultly` program for a target.

    bill-of-materials.py <target triple> > vaultly.cdx.json

It lists the crates that `cargo tree` names for the released program: normal
and build dependencies on that target, without test dependencies. It is made
from Cargo.lock, not from the finished binary.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = "vaultly"


def package_url(package):
    return f"pkg:cargo/{package['name']}@{package['version']}"


def bill(metadata, used, target):
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    checksums = lock_checksums(Path(metadata["workspace_root"]) / "Cargo.lock")
    [root] = [i for i in metadata["workspace_members"] if packages[i]["name"] == ROOT]

    def is_used(package_id):
        package = packages[package_id]
        return (package["name"], package["version"]) in used

    def dependencies(node_id):
        return sorted(
            dep["pkg"]
            for dep in nodes[node_id]["deps"]
            if is_used(dep["pkg"])
            and any(kind["kind"] != "dev" for kind in dep["dep_kinds"])
        )

    def component(package_id):
        package = packages[package_id]
        url = package_url(package)
        out = {
            "type": "application" if package_id == root else "library",
            "bom-ref": url,
            "name": package["name"],
            "version": package["version"],
            "purl": url,
        }
        if package.get("license"):
            # Older crates separate the choices with a slash.
            expression = re.sub(r"\s*/\s*", " OR ", package["license"])
            out["licenses"] = [{"expression": expression}]
        checksum = checksums.get((package["name"], package["version"]))
        if checksum:
            out["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        return out

    order = sorted(filter(is_used, nodes), key=lambda i: package_url(packages[i]))
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": component(root),
            "properties": [{"name": "vaultly:target", "value": target}],
        },
        "components": [component(i) for i in order if i != root],
        "dependencies": [
            {
                "ref": package_url(packages[i]),
                "dependsOn": sorted(package_url(packages[d]) for d in dependencies(i)),
            }
            for i in order
        ],
    }


def lock_checksums(path):
    found = {}
    for entry in path.read_text().split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(\w+) = "([^"]*)"$', entry, re.MULTILINE))
        if "checksum" in fields:
            found[fields["name"], fields["version"]] = fields["checksum"]
    return found


def cargo(*arguments):
    manifest = Path(__file__).resolve().parent.parent / "rust" / "Cargo.toml"
    command = ["cargo", *arguments, "--locked", f"--manifest-path={manifest}"]
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    target = sys.argv[1]
    # `cargo metadata` also has what only tests or other features switch on.
    tree = cargo("tree", f"--package={ROOT}", "--edges=normal,build", f"--target={target}",
                 "--prefix=none", "--format={p}")
    used = {(line.split()[0], line.split()[1].removeprefix("v")) for line in tree.splitlines() if line}
    metadata = json.loads(cargo("metadata", "--format-version=1", f"--filter-platform={target}"))
    json.dump(bill(metadata, used, target), sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
