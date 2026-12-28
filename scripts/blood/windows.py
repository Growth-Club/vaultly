"""Cross-build the experimental x64 Windows CLI on Linux for native smoke tests.

This program deliberately has no archive or publishing step. The release
matrix is defined separately in the native packager.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

from candidate import BUILD, ROOT, prepare

sys.path.insert(0, str(BUILD))
from build import modules, optimization
from native import SOURCES, cmake_options, unpack

MINGW = "x86_64-w64-mingw32-"
IR_TARGET = "x86_64-pc-windows-msvc"
LINK_TARGET = "x86_64-w64-windows-gnu"
SYSTEM = ("ws2_32 bcrypt crypt32 secur32 winmm advapi32 shell32 ole32 uuid wer "
          "synchronization normaliz iphlpapi user32 version ntdll ssp msvcrt").split()


def executable(name):
    found = shutil.which(name)
    if not found:
        raise ValueError("Missing build tool " + name)
    return Path(found).absolute()


class Windows:
    def __init__(self, work, cc, jobs):
        self.work = work
        self.prefix = work / "native"
        self.cc = executable(cc)
        self.jobs = jobs
        self.gcc = executable(MINGW + "gcc-posix")
        self.rc = executable(MINGW + "windres")
        self.env = os.environ.copy()
        for key in ("CC", "AR", "RANLIB", "CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS",
                    "CPATH", "C_INCLUDE_PATH", "LIBRARY_PATH", "PKG_CONFIG_PATH", "SDKROOT"):
            self.env.pop(key, None)
        # OpenSSL invokes the unqualified MinGW compiler. Keep the choice of
        # threading model local to this build, independent of alternatives.
        tools = work / "bin"
        tools.mkdir()
        (tools / (MINGW + "gcc")).symlink_to(self.gcc)
        self.env.update(PATH=str(tools) + os.pathsep + self.env["PATH"],
                        BLOOD_CPU="generic", BLOOD_CC=str(self.cc))

    def run(self, cwd, *cmd, **kwargs):
        return subprocess.run(cmd, cwd=cwd, env=self.env, check=True, **kwargs)

    def library(self, name):
        result = self.run(self.work, self.gcc, "-print-file-name=" + name,
                          text=True, stdout=subprocess.PIPE)
        return Path(result.stdout.strip()).resolve(strict=True)

    def native(self, cache):
        self.prefix.mkdir()
        for item in SOURCES:
            name = item["name"]
            src = unpack(item, cache, self.work)
            print(f"Building {name} for Windows", flush=True)
            if name == "openssl":
                self.run(src, "perl", "Configure", "mingw64", "--cross-compile-prefix=" + MINGW,
                         "no-asm", "no-shared", "no-tests", "no-autoload-config", "no-apps",
                         "no-module", "no-docs", "threads", "--prefix=/usr", "--libdir=lib")
                self.run(src, "make", f"-j{self.jobs}", "build_libs")
                stage = self.work / "staged"
                self.run(src, "make", "DESTDIR=" + str(stage), "install_dev")
                shutil.copytree(stage / "usr", self.prefix, dirs_exist_ok=True, symlinks=True)
            else:
                build = src.parent / "build"
                self.run(src, "cmake", "-S", src, "-B", build, "-DCMAKE_SYSTEM_NAME=Windows",
                         "-DCMAKE_C_COMPILER=" + str(self.gcc), "-DCMAKE_RC_COMPILER=" + str(self.rc),
                         "-DCMAKE_INSTALL_PREFIX=" + str(self.prefix), "-DCMAKE_INSTALL_LIBDIR=lib",
                         "-DBUILD_SHARED_LIBS=OFF", "-DBUILD_TESTING=OFF", "-DCMAKE_BUILD_TYPE=Release",
                         *cmake_options(name, self.prefix, schannel=True))
                self.run(src, "cmake", "--build", build, "-j", str(self.jobs))
                self.run(src, "cmake", "--install", build)

    def compile(self, item):
        index, (path, size, options) = item
        if path.stat().st_size != size:
            raise ValueError("Truncated module " + path.name)
        out = self.work / "obj" / f"{index}.obj"
        if path.suffix == ".ll":
            # Use LLVM's Windows GNU runtime ABI for the MinGW stack probes
            # and CRT. Blood's Windows frontend currently emits MSVC flags.
            flags = list(options)
            flags.remove("--target=" + IR_TARGET)
            flags.remove("-fms-runtime-lib=dll")
            self.run(self.work, self.cc, "--target=" + LINK_TARGET, *flags, "-c", path, "-o", out)
        else:
            # Keep __FILE__ in native diagnostics independent of the runner's checkout.
            self.run(self.work, self.gcc, "-O2", "-Wall", "-Wextra", "-fstack-protector-strong",
                     "-fvisibility=hidden", "-D_CRT_SECURE_NO_WARNINGS", "-DCURL_STATICLIB",
                     f"-ffile-prefix-map={self.work / 'ir'}=vaultly",
                     "-DYAML_DECLARE_STATIC", "-I", self.prefix / "include", "-c", path, "-o", out)
        return out

    def build(self):
        ir = self.work / "ir"
        self.run(ROOT, "blood", "build", "vaultly.main", "--release", "--frozen", "--target",
                 IR_TARGET, "--emit", "ir", "-o", ir)
        items = list(modules(ir, "vaultly.main", IR_TARGET))
        if optimization(items) != 1 or not any(path.name == "windows_files.c" for path, _, _ in items):
            raise ValueError("Incomplete Windows build inputs")
        (self.work / "obj").mkdir()
        with ThreadPoolExecutor(max_workers=self.jobs) as pool:
            objects = list(pool.map(self.compile, enumerate(items)))
        libs = [self.prefix / "lib" / ("lib" + name + ".a") for name in
                ("curl", "crypto", "brotlidec", "brotlicommon", "yaml", "zs")]
        dest = self.work / "vaultly.exe"
        self.run(self.work, self.cc, "--target=" + LINK_TARGET,
                 "--sysroot=" + str(self.library("libmsvcrt.a").parents[1]),
                 "-L", self.library("libgcc.a").parent, "-fuse-ld=lld", "-static",
                 "-Wl,--gc-sections,--dynamicbase,--nxcompat,--no-insert-timestamp", *objects, *libs,
                 *("-l" + name for name in SYSTEM), "-o", dest)
        check = self.run(self.work, MINGW + "objdump", "-p", dest, text=True, stdout=subprocess.PIPE)
        dlls = {d.lower() for d in re.findall(r"DLL Name: (\S+)", check.stdout)}
        system = {item + ".dll" for item in SYSTEM} | {"kernel32.dll", "api-ms-win-core-synch-l1-2-0.dll"}
        image = dest.read_bytes()
        if not dlls or dlls - system or b"VAULTLY_TEST_" in image:
            raise ValueError("Unexpected Windows imports or private test hooks")
        # The COFF timestamp follows the PE signature, machine and section count.
        pe = int.from_bytes(image[0x3c:0x40], "little")
        if image[pe + 8:pe + 12] != bytes(4) or os.fsencode(self.work / "ir") in image:
            raise ValueError("Windows executable contains a timestamp or local source path")
        if not all(flag in check.stdout for flag in ("DYNAMIC_BASE", "HIGH_ENTROPY_VA", "NX_COMPAT")):
            raise ValueError("Missing Windows executable flags")
        print(f"Experimental Windows CLI for native testing at {dest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("-j", "--jobs", type=int, default=min(os.cpu_count() or 1, 8))
    args = parser.parse_args()
    if platform.system() != "Linux" or args.jobs < 1:
        parser.error("Use Linux with at least one build job")
    work = args.workspace.resolve()
    work.mkdir(mode=0o700, parents=True)
    prepare(args.sdk.resolve())
    build = Windows(work, args.cc, args.jobs)
    build.native(args.cache.resolve() if args.cache else work / "downloads")
    build.build()
