"""Compile portable CLI and Platform candidates without changing the installed CLI.

Blood emits the target's LLVM modules and declares the required C adapters.
Compile them in a fresh directory and link the pinned native archives by
absolute path. This also allows an Apple Silicon builder to target Intel.
"""
import json
import os
import re
import shlex
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from native import MACOS_MIN, ROOT, Toolchain, arguments, sources


def darwin_bindings(target):
    # Rebind only imports of the emitted modules, never the adapters
    # themselves or any of the third-party archives.
    names = {
        "os_sync_wait_on_address": "vaultly_wait",
        "os_sync_wait_on_address_with_timeout": "vaultly_wait_for",
        "os_sync_wake_by_address_any": "vaultly_wake_one",
        "os_sync_wake_by_address_all": "vaultly_wake_all",
    }
    if target == "x86_64-apple-darwin":
        names.update({
            "posix_spawn_file_actions_addchdir_np": "vaultly_spawn_chdir",
            "posix_spawn_file_actions_destroy": "vaultly_spawn_destroy",
            "posix_spawn": "vaultly_spawn",
            "posix_spawnp": "vaultly_spawnp",
        })
    return names


def darwin_options(options, target, arch):
    # Replace the deployment target in the compiler's command line. The
    # emitted LLVM target triple itself carries no minimum OS version.
    platform = "--target=" + arch + "-apple-macosx"
    selected, = [flag for flag in options if flag.startswith("--target=")]
    if not re.fullmatch(re.escape(platform) + r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", selected):
        raise ValueError(f"Unexpected Darwin compiler target {selected}")
    return [platform + MACOS_MIN[target] if flag == selected else flag for flag in options]


def modules(ir, entry, target):
    lines = (ir / "MANIFEST.txt").read_text().splitlines()
    if lines[:3] != ["schema: b2.seed.ir.v1", "entry: " + entry, "target: " + target]:
        raise ValueError("Unexpected Blood build manifest")
    for line in lines:
        if line.startswith("cflags: "):
            ir_flags = shlex.split(line[8:])
        elif line.startswith("native-cflags: "):
            c_flags = shlex.split(line[15:])
        elif line.startswith("native-src: "):
            name, size, _ = line[12:].split()
            if not re.fullmatch(r"native/p\d+/[a-zA-Z0-9_]+\.c", name):
                raise ValueError("Unexpected native path")
            yield ir / name, int(size), c_flags
        elif re.match(r"^\d{4}-", line):
            name, size, _ = line.split()
            if not re.fullmatch(r"\d{4}-[a-zA-Z0-9_]+\.ll", name):
                raise ValueError("Unexpected module path")
            yield ir / name, int(size), ir_flags


def optimization(items):
    levels = {option for path, _, flags in items if path.suffix == ".ll"
              for option in flags if option.startswith("-O")}
    if levels == {"-O0"}:
        return 0
    if levels and levels <= {"-O1", "-O2", "-O3", "-Os", "-Oz"}:
        return 1
    raise ValueError("Unexpected LLVM optimization flags")


def link(build, ir, entry, dest, work):
    items = list(modules(ir, entry, build.target))
    if not items or not any(path.suffix == ".ll" for path, _, _ in items):
        raise ValueError("Missing Blood modules")

    optimized = optimization(items)
    if build.macos:
        objcopy = shutil.which("llvm-objcopy")
        if not objcopy:
            raise ValueError("The portable Mac build requires llvm-objcopy")
        bindings = [f"--redefine-sym=_{src}=_{dst}" for src, dst in darwin_bindings(build.target).items()]

    def compile_one(task):
        index, (path, size, options) = task
        if path.stat().st_size != size:
            raise ValueError(f"Incomplete module {path}")
        out = work / f"{index}.o"
        extra = []
        if build.macos:
            options = darwin_options(options, build.target, build.arch)
        if path.suffix == ".c":
            extra = ["-I", build.prefix / "include", "-fPIC", "-fstack-protector-strong",
                     "-D_FORTIFY_SOURCE=2", "-fvisibility=hidden",
                     f"-ffile-prefix-map={ir}=vaultly"]
            if build.target == "x86_64-apple-darwin" and path.name == "process.c":
                extra.extend(["-DVAULTLY_INTEL_SPAWN", "-I", ROOT / "release"])
            if entry == "benchmark.main":
                extra.append(f"-DVAULTLY_BENCH_OPT={optimized}")
        build.run(work, build.cc, *options, *build.flags, *extra, "-c", path, "-o", out)
        if build.macos and path.suffix == ".ll":
            build.run(work, objcopy, *bindings, out)
        return out

    with ThreadPoolExecutor(max_workers=int(build.jobs)) as pool:
        objects = list(pool.map(compile_one, enumerate(items)))
    platform = entry == "native.main"
    libraries = [] if platform else ["crypto", "brotlidec", "brotlicommon", "yaml"]
    if build.macos:
        adapters = ["darwin_wait"]
        if build.arch == "x86_64":
            adapters.append("darwin_spawn")
        for name in adapters:
            path = ROOT / "release" / (name + ".c")
            out = work / (name + ".o")
            build.run(work, build.cc, *build.flags, "-O2", "-fPIC", "-fstack-protector-strong",
                      "-fvisibility=hidden", "-Werror=unguarded-availability", "-c", path, "-o", out)
            objects.append(out)
        system = ["-Wl,-dead_strip"]
        if not platform:
            system.extend(["-lcurl", "-lz", "-framework", "Security", "-framework", "CoreFoundation"])
    else:
        if not platform:
            libraries = ["curl", "ssl", *libraries, "z"]
        system = ["-pthread", "-ldl", "-pie", "-Wl,-z,relro,-z,now,-z,noexecstack,--gc-sections"]
    archives = [build.prefix / "lib" / f"lib{name}.a" for name in libraries]
    target = work / "program"
    build.run(work, build.cc, *build.flags, *objects, *archives, *system, "-lm", "-o", target)
    target.chmod(0o755)
    os.replace(target, dest)


def compile_entry(build, entry, output):
    dest = output.absolute()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as folder:
        work = Path(folder)
        ir = work / "ir"
        build.run(ROOT.parents[2], "blood", "build", entry, "--release", "--frozen", "--emit", "ir",
                  "--target", build.target, "-o", ir,
                  extra={"BLOOD_CPU": "generic", "BLOOD_CC": build.cc})
        link(build, ir, entry, dest, work)


def main():
    parser = arguments(__doc__, archives=False)
    parser.add_argument("-o", "--out", type=Path, required=True)
    parser.add_argument("--entry", choices=("vaultly", "mcp", "benchmark", "native"), default="vaultly")
    args = parser.parse_args()
    build = Toolchain(args)
    if args.entry != "native":
        if not build.prefix:
            parser.error("--prefix must point to the libraries from release/native.py")
        lock = json.loads((build.prefix / "sources.json").read_text())
        if lock != {"target": args.target, "sources": list(sources(args.target))}:
            parser.error("The native archives were built with different dependencies or for a different target")
    compile_entry(build, args.entry + ".main", args.out)


if __name__ == "__main__":
    main()
