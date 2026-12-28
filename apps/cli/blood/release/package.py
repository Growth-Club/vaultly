"""Package a tested Blood executable and describe its actual build inputs."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from native import ROOT, TARGETS, sources

REPO = ROOT.parents[2]
VENDORED = (
    ("mime_guess", "2.0.5", "MIT", "mime-NOTICE.txt"),
    ("qrcodegen", "1.8.0", "MIT", "qr-NOTICE.txt"),
    ("unicode-normalization", "0.1.26", "Unicode-3.0", "unicode-NOTICE.txt"),
    ("unicode-width", "0.2.3", "MIT", "unicode-width-NOTICE.txt"),
)


def notices(prefix, sdk, target):
    files = [("Vaultly", REPO / "LICENSE")]
    files += [("Blood " + name, sdk / name)
              for name in ("LICENSE", "THIRD-PARTY-NOTICES.md", "UNICODE-LICENSE.txt")]
    files += [(name, ROOT / path) for name, _, _, path in VENDORED]
    files += [(f'{d["name"]} {d["version"]}', prefix / "licenses" / (d["name"] + ".txt"))
              for d in sources(target)]
    return "\n".join(f"{title}\n{'=' * len(title)}\n\n{file.read_text().rstrip()}\n" for title, file in files)


def component(name, version, license_name, kind="library"):
    return {"bom-ref": name, "type": kind, "name": name, "version": version,
            "licenses": [{"expression": license_name}]}


def digest(algo, value):
    return [{"alg": algo, "content": value}]


def toolchain():
    version, = re.findall(r'toolchain:\s*"([0-9.]+)"', (REPO / "workspace.blood").read_text())
    return version


def inventory(checksum, version, target, lookup):
    """Follow runtime dependencies from the CLI, excluding build and test programs."""
    root = component("vaultly", version, "MIT", "application")
    root["hashes"] = digest("SHA-256", checksum)
    components = {"blood": component("blood", toolchain(), "MIT")}
    graph = {"blood": set()}

    def visit(name):
        if name in graph:
            return
        node = lookup(name)
        if node["test_only"] or node["name"] != name:
            raise ValueError("Unexpected package metadata")
        source = node["source"]
        if name != "vaultly":
            row = component(name, node["version"], "MIT")
            if source["kind"] == "git":
                algo, value = source["hash"].split(":")
                if algo != "blake3":
                    raise ValueError("Unexpected package hash")
                row["hashes"] = digest("BLAKE3", value)
                url = source["url"].removesuffix(".git") + "/tree/" + source["commit"] + "/" + source["path"]
                row["externalReferences"] = [{"type": "vcs", "url": url}]
            elif source["kind"] != "workspace":
                raise ValueError("Unexpected dependency source")
            components[name] = row
        graph[name] = {"blood", *node["deps"]}
        for dep in node["deps"]:
            visit(dep)

    visit("vaultly")
    for item in sources(target):
        name = item["name"]
        row = component(name, item["version"], item["license"])
        row["externalReferences"] = [{"type": "distribution", "url": item["url"],
                                      "hashes": digest("SHA-256", item["sha256"])}]
        components[name] = row
        graph[name] = {"openssl"} if name == "curl" else set()
        graph["vaultly"].add(name)
    # These inputs are data tables or ported code, not linked Rust libraries.
    for name, ver, license_name, notice in VENDORED:
        row = component(name, ver, license_name, "data" if name != "qrcodegen" else "library")
        row["properties"] = [{"name": "vaultly:notice", "value": notice}]
        components[name] = row
        graph[name] = set()
        graph["vaultly"].add(name)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": root, "properties": [{"name": "vaultly:target", "value": target}]},
        "components": [components[k] for k in sorted(components)],
        "dependencies": [{"ref": k, "dependsOn": sorted(graph[k])} for k in sorted(graph)],
    }


def bill(binary, version, target, sdk):
    compiler = sdk / "blood"
    reported = subprocess.check_output([compiler, "--version"], text=True, stderr=subprocess.STDOUT)
    if reported.split()[:2] != ["blood", toolchain()]:
        raise ValueError("SDK version differs from workspace")

    def lookup(name):
        raw = subprocess.check_output([compiler, "pkg", "info", name, "--frozen", "--json"], cwd=ROOT)
        return json.loads(raw)

    return inventory(hashlib.sha256(binary.read_bytes()).hexdigest(), version, target, lookup)


def assemble(binary, target, tag, out, report, license_text, env):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) or target not in TARGETS:
        raise ValueError("Unexpected tag or target")
    root = report["metadata"]["component"]
    if (root["name"], root["version"]) != ("vaultly", tag[1:]):
        raise ValueError("Unexpected program version")
    if report["metadata"]["properties"] != [{"name": "vaultly:target", "value": target}]:
        raise ValueError("Unexpected program architecture")
    if root["hashes"] != digest("SHA-256", hashlib.sha256(binary.read_bytes()).hexdigest()):
        raise ValueError("The SBOM does not describe this binary")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "THIRD-PARTY-NOTICES.txt"
        path.write_text(license_text)
        subprocess.run([ROOT.parent / "scripts/package-release.sh", binary.resolve(), target,
                        tag, out, path], check=True, env=env)
    (out / f"vaultly-{target}-{tag}.cdx.json").write_text(json.dumps(report, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("tag")
    parser.add_argument("out", type=Path)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True, help="Directory containing blood and its notices")
    parser.add_argument("--prepare-only", action="store_true",
                        help="Prepare notices and SBOM for testing on another machine of the target architecture")
    args = parser.parse_args()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", args.tag):
        parser.error("Expected vMAJOR.MINOR.PATCH")
    inputs = json.loads((args.prefix / "sources.json").read_text())
    if inputs != {"target": args.target, "sources": list(sources(args.target))}:
        parser.error("Native libraries do not match selected target or native.lock.json")
    report = bill(args.binary, args.tag[1:], args.target, args.sdk.resolve())
    license_text = notices(args.prefix, args.sdk, args.target)
    if args.prepare_only:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "THIRD-PARTY-NOTICES.txt").write_text(license_text)
        (args.out / "vaultly.cdx.json").write_text(json.dumps(report, indent=2) + "\n")
    else:
        assemble(args.binary, args.target, args.tag, args.out, report, license_text, None)


if __name__ == "__main__":
    main()
