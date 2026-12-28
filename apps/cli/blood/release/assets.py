"""Check an entire release offline. Never run a program from a downloaded archive."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tarfile

from native import MACOS_MIN, ROOT, TARGETS, sources
from package import REPO, VENDORED, inventory

sys.path.insert(0, str(REPO / "scripts/blood"))
from cli_version import version


def check_macos_version(data, target):
    """Read both Darwin load command encodings, including on the Linux verifier."""
    if len(data) < 32:
        raise ValueError("Truncated Mach-O header")
    count, size = struct.unpack_from("<II", data, 16)
    start, end = 32, 32 + size
    if end > len(data) or count > size // 8:
        raise ValueError("Truncated Mach-O commands")
    versions = []
    for _ in range(count):
        if start + 8 > end:
            raise ValueError("Missing Mach-O command")
        code, length = struct.unpack_from("<II", data, start)
        if length < 8 or length % 8 or start + length > end:
            raise ValueError("Inconsistent Mach-O command length")
        if code == 0x24:  # LC_VERSION_MIN_MACOSX
            if length != 16:
                raise ValueError("Invalid macOS version command")
            versions.append(struct.unpack_from("<I", data, start + 8)[0])
        elif code == 0x32:  # LC_BUILD_VERSION
            if length < 24 or struct.unpack_from("<I", data, start + 8)[0] != 1:
                raise ValueError("Expected a macOS build command")
            versions.append(struct.unpack_from("<I", data, start + 12)[0])
        start += length
    major, minor = map(int, MACOS_MIN[target].split("."))
    if start != end or versions != [(major << 16) | (minor << 8)]:
        raise ValueError(f"Expected a macOS {MACOS_MIN[target]} deployment target")


def check_program(data, target, *, cli=False):
    if target not in TARGETS:
        raise ValueError("Unknown target")
    if cli and b"Usage: vaultly" not in data:
        raise ValueError("Missing embedded CLI help")
    if b"VAULTLY_TEST_" in data:
        raise ValueError("The executable contains a test hook")
    arm = target.startswith("aarch64-")
    if target.endswith("linux-gnu"):
        if (not data.startswith(b"\x7fELF\x02\x01") or int.from_bytes(data[18:20], "little") != (183 if arm else 62)
                or int.from_bytes(data[16:18], "little") != 3):
            raise ValueError("Expected a position independent Linux executable of the selected architecture")
    else:
        if (not data.startswith(b"\xcf\xfa\xed\xfe") or int.from_bytes(data[4:8], "little") != (0x100000C if arm else 0x1000007)
                or int.from_bytes(data[12:16], "little") != 2):
            raise ValueError("Expected a Mach-O executable of the selected architecture")
        check_macos_version(data, target)


def locked_packages():
    """Read the flat dependency records independently of the build machine's SDK."""
    packages = {}
    lock = (REPO / "package.lock").read_text()
    entries = re.findall(r'LockedDep\s*\{([^{}]*)\}', lock)
    if not entries or len(entries) != lock.count("LockedDep"):
        raise ValueError("Unexpected Blood lock format")
    for block in entries:
        fields = re.findall(r'(\w+):\s*"([^"]+)"', block)
        source = dict(fields)
        if len(fields) != len(source):
            raise ValueError("Duplicate field in Blood lock")
        name = source.pop("name")
        version = source.pop("version")
        if (name in packages or not re.fullmatch("[0-9a-f]{40}", source["commit"])
                or not re.fullmatch("blake3:[0-9a-f]{64}", source["hash"])):
            raise ValueError("Invalid or duplicate Blood lock record")
        deps = re.findall(r'deps:\s*(\[[^\]]*\])', block)
        if len(deps) != block.count("deps:") or len(deps) > 1:
            raise ValueError("Unexpected locked dependencies")
        packages[name] = {"name": name, "test_only": False, "version": version,
                          "source": {**source, "kind": "git"}, "deps": json.loads(deps[0]) if deps else []}

    for directory in (ROOT, ROOT.parent / "phone", REPO / "packages/wire"):
        manifest = (directory / "package.blood").read_text()
        name = re.match(r'\s*Package\s*\{\s*name:\s*"(\w+)"', manifest)[1]
        deps = re.findall(r'\bDep\s*\{\s*name:\s*"([\w.]+)"', manifest)
        if name in packages or len(deps) != len(re.findall(r'\bDep\b', manifest)):
            raise ValueError("Invalid or duplicate workspace record")
        declared = re.search(r'\bversion:\s*"([^"]+)"', manifest)
        packages[name] = {"name": name, "test_only": False, "version": declared[1] if declared else "0.1.0",
                          "source": {"kind": "workspace"}, "deps": deps}
    return packages


def check_bill(path, binary, target, tag):
    packages = locked_packages()
    expected = inventory(hashlib.sha256(binary).hexdigest(), tag[1:], target, packages.__getitem__)
    if path.read_bytes() != (json.dumps(expected, indent=2) + "\n").encode():
        raise ValueError("SBOM differs from the executable, target, version or locked dependency graph")


def check_archive(folder, target, tag):
    name = f"vaultly-{target}-{tag}"
    path = folder / f"{name}.tar.gz"
    checksum = hashlib.sha256(path.read_bytes()).hexdigest()
    if (folder / f"{name}.sha256").read_bytes() != f"{checksum}  {path.name}\n".encode():
        raise ValueError("Wrong archive checksum")
    with tarfile.open(path, mode="r:gz") as archive:
        members = [(m.name, m.type, m.mode, m.uid, m.gid, m.mtime) for m in archive]
        if members != [(name, tarfile.DIRTYPE, 0o755, 0, 0, 0),
                       (f"{name}/vaultly", tarfile.REGTYPE, 0o755, 0, 0, 0),
                       (f"{name}/THIRD-PARTY-NOTICES.txt", tarfile.REGTYPE, 0o644, 0, 0, 0)]:
            raise ValueError("Unexpected files or metadata in candidate archive")
        notices = archive.extractfile(f"{name}/THIRD-PARTY-NOTICES.txt").read().decode()
        binary = archive.extractfile(f"{name}/vaultly").read()
    check_program(binary, target, cli=True)
    check_bill(folder / f"{name}.cdx.json", binary, target, tag)
    for _, _, _, path in VENDORED:
        if (ROOT / path).read_text().rstrip() not in notices:
            raise ValueError("Missing ported data notice")
    required = [(REPO / "LICENSE").read_text().rstrip(), "Blood LICENSE",
                "Blood THIRD-PARTY-NOTICES.md", "Blood UNICODE-LICENSE.txt",
                *(f'{row["name"]} {row["version"]}' for row in sources(target))]
    if any(item not in notices for item in required):
        raise ValueError("Incomplete archive notices")
    return notices


def check_tools(path):
    definitions = (ROOT / "src/contract.blood").read_text().split("priv fn definition_rows()")[0]
    tools = [json.loads(row) for row in re.findall(r'^        r##"(.*)"##,$', definitions, flags=re.M)]
    fingerprints = {tool["tool"]: tool["fingerprint"] for tool in tools}
    canonical = json.dumps(fingerprints, sort_keys=True, separators=(",", ":")).encode()
    expected = {"fingerprint": "sha256:" + hashlib.sha256(canonical).hexdigest(),
                "tools": tools, "version": version()}
    if (not tools or len(tools) != len(fingerprints)
            or path.read_bytes() != (json.dumps(expected, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode()):
        raise ValueError("The capability catalog differs from the source contract")


def contents(folder, names, *, directories=False):
    files = list(folder.iterdir())
    if ({item.name for item in files} != names
            or any(item.is_symlink() or not (item.is_dir() if directories else item.is_file()) for item in files)):
        raise ValueError("Unexpected or missing release files")


def check_set(folder, tag, *, grouped=False):
    if tag != "v" + version():
        raise ValueError("Tag differs from the workspace version")
    catalog = f"vaultly-tools-{tag}.json"
    reference = "x86_64-unknown-linux-gnu"
    files = {target: {f"vaultly-{target}-{tag}.{ext}" for ext in ["tar.gz", "sha256", "cdx.json"]}
             for target in TARGETS}
    files[reference].add(catalog)
    locations = {target: folder / f"checked-blood-{target}" if grouped else folder for target in TARGETS}
    all_files = set.union(*files.values())
    if grouped:
        # Validate each upload before the signing job merges the directories.
        contents(folder, {path.name for path in locations.values()}, directories=True)
        for target, path in locations.items():
            contents(path, files[target])
    else:
        contents(folder, all_files)
    check_tools(locations[reference] / catalog)
    checksums = {}
    for target, path in locations.items():
        check_archive(path, target, tag)
        checksums[target] = (path / f"vaultly-{target}-{tag}.sha256").read_text().split()[0]
    print(f"Verified {len(all_files)} files for {tag} on {len(TARGETS)} targets.")
    return checksums


def formula(tag, checksums):
    """Prepare the next tap change for review without updating the published formula."""
    if (tag != "v" + version() or set(checksums) != set(TARGETS)
            or any(not re.fullmatch("[0-9a-f]{64}", value) for value in checksums.values())):
        raise ValueError("Missing tag or target digest")
    repo = "https://github.com/Growth-Club/vaultly"
    lines = [
        "class Vaultly < Formula",
        '  desc "Agent-first encrypted credential manager with Cloudflare integration"',
        f'  homepage "{repo}"',
        f'  version "{tag[1:]}"',
        '  license "MIT"',
    ]
    for system, suffix in (("macos", "apple-darwin"), ("linux", "unknown-linux-gnu")):
        lines.extend(["", f"  on_{system} do"])
        for arch, prefix in (("arm", "aarch64"), ("intel", "x86_64")):
            target = f"{prefix}-{suffix}"
            lines.extend([
                f"    on_{arch} do",
                f'      url "{repo}/releases/download/{tag}/vaultly-{target}-{tag}.tar.gz"',
                f'      sha256 "{checksums[target]}"',
                "    end",
                "",
            ])
        lines[-1] = "  end"
    lines.extend([
        "",
        "  def install",
        '    bin.install "vaultly"',
        '    doc.install "THIRD-PARTY-NOTICES.txt"',
        "  end",
        "",
        "  test do",
        '    assert_match version.to_s, shell_output("#{bin}/vaultly version").strip',
        "  end",
        "end",
        "",
    ])
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--tag", default="v" + version())
    parser.add_argument("--grouped", action="store_true", help="Check separate per-target artifact directories")
    parser.add_argument("--formula", type=Path, help="Write the proposed Homebrew formula to a new file")
    args = parser.parse_args()
    hashes = check_set(args.folder, args.tag, grouped=args.grouped)
    if args.formula:
        with args.formula.open("x") as output:
            output.write(formula(args.tag, hashes))
