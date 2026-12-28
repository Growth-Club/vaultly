"""Exercise the offline release checks with a real, locally verified Linux package."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import tarfile
import tempfile

from assets import check_archive, check_bill, check_macos_version, check_program, check_set, check_tools, version

TARGET = "x86_64-unknown-linux-gnu"


def reject(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise AssertionError(f"{check.__name__} accepted a mismatched release input")


def macos_commands():
    """Unit-test both load command layouts, independently of native execution."""
    intel, arm = "x86_64-apple-darwin", "aarch64-apple-darwin"

    def commands(*rows):
        data = b"".join(rows)
        return bytes(16) + struct.pack("<II", len(rows), len(data)) + bytes(8) + data

    old = struct.pack("<4I", 0x24, 16, 0x0A0C00, 0)
    current = struct.pack("<6I", 0x32, 24, 1, 0x0B0000, 0, 0)
    check_macos_version(commands(old), intel)
    check_macos_version(commands(current), arm)
    reject(check_macos_version, commands(current), intel)
    reject(check_macos_version, commands(old), arm)
    for target in (intel, arm):
        reject(check_macos_version, commands(), target)
        reject(check_macos_version, commands(old, current), target)
        reject(check_macos_version, commands(struct.pack("<6I", 0x32, 24, 1, 0x0F0000, 0, 0)), target)
        reject(check_macos_version, commands(struct.pack("<6I", 0x32, 24, 2, 0x0B0000, 0, 0)), target)
        reject(check_macos_version, commands(struct.pack("<II", 0x24, 0)), target)
        reject(check_macos_version, commands(current)[:-1], target)


def verify(folder, candidate, out):
    macos_commands()
    tag = "v" + version()
    name = f"vaultly-{TARGET}-{tag}"
    check_archive(folder, TARGET, tag)
    binary = (candidate / "vaultly").read_bytes()
    check_program(binary, TARGET, cli=True)
    reject(check_program, binary, "aarch64-unknown-linux-gnu")
    reject(check_program, binary, "x86_64-apple-darwin")
    reject(check_program, binary + b"VAULTLY_TEST_", TARGET)
    for program in [*sorted((candidate / "tests").iterdir()), candidate / "vaultly-bench",
                    candidate / "vaultly-platform"]:
        reject(lambda data: check_program(data, TARGET, cli=True), program.read_bytes())
    reject(check_set, folder, tag)
    reject(check_set, folder, tag + ".0")

    catalog = f"vaultly-tools-{tag}.json"
    check_tools(folder / catalog)
    saved = (folder / catalog).read_bytes()
    for change in (saved.replace(b'"tools":', b'"tools": [], "tools":', 1),
                   saved.replace(b'"allowedByDefault": true', b'"allowedByDefault": false', 1)):
        (out / catalog).write_bytes(change)
        reject(check_tools, out / catalog)

    bill = out / f"{name}.cdx.json"
    shutil.copyfile(folder / bill.name, bill)
    check_bill(bill, binary, TARGET, tag)
    reject(check_bill, bill, binary[:-1], TARGET, tag)
    reject(check_bill, bill, binary, TARGET, tag + "0")
    reject(check_bill, bill, binary, "aarch64-unknown-linux-gnu", tag)
    original = json.loads(bill.read_bytes())
    for change in ("duplicate", "remove", "graph", "source", "sdk", "checksum"):
        data = copy.deepcopy(original)
        components = {row["name"]: row for row in data["components"]}
        if change == "duplicate":
            data["components"].append(components["http"])
        elif change == "remove":
            data["components"].remove(components["curl"])
        elif change == "graph":
            next(row for row in data["dependencies"] if row["ref"] == "http")["dependsOn"].remove("html")
        elif change == "source":
            components["openssl"]["externalReferences"][0]["url"] = "https://example.invalid"
        elif change == "sdk":
            components["blood"]["version"] = "0.0.0"
        elif change == "checksum":
            components["tls.io"]["hashes"][0]["content"] = "0" * 64
        bill.write_text(json.dumps(data, indent=2) + "\n")
        reject(check_bill, bill, binary, TARGET, tag)
    shutil.copyfile(folder / bill.name, bill)

    archive = out / f"{name}.tar.gz"
    checksum = out / f"{name}.sha256"
    shutil.copyfile(folder / archive.name, archive)
    checksum.write_bytes(b"")
    reject(check_archive, out, TARGET, tag)
    # Even a consistent checksum must fail on links and extra members.
    for case in ("symlink", "duplicate", "extra"):
        with tarfile.open(folder / archive.name) as source, tarfile.open(archive, "w:gz", compresslevel=1) as dest:
            for item in source:
                if item.name == name + "/vaultly" and case == "symlink":
                    item.type, item.size, item.linkname = tarfile.SYMTYPE, 0, "other"
                dest.addfile(item, source.extractfile(item) if item.isfile() else None)
            if case != "symlink":
                dest.addfile(tarfile.TarInfo(name + ("/vaultly" if case == "duplicate" else "/probe")))
        checksum.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
        reject(check_archive, out, TARGET, tag)
    print("Release checks rejected mismatched archives, inventories, tools and test programs.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="The x86_64 Linux verify.py output alone")
    parser.add_argument("candidate", type=Path, help="The corresponding unarchived build")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        verify(options.folder, options.candidate, Path(work))
