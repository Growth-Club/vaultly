"""Build the native adapters' dependencies in a private, target-specific prefix.

The archive hashes here and in the SBOM come from native.lock.json. On macOS
we use the system libcurl and zlib, including the platform TLS trust store.
"""
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = json.loads((ROOT / "native.lock.json").read_text())
TARGETS = {
    "x86_64-unknown-linux-gnu": "linux-x86_64",
    "aarch64-unknown-linux-gnu": "linux-aarch64",
    "x86_64-apple-darwin": "darwin64-x86_64-cc",
    "aarch64-apple-darwin": "darwin64-arm64-cc",
}
# Deployment versions from the Intel and Apple Silicon v1.3.0 archives.
MACOS_MIN = {"x86_64-apple-darwin": "10.12", "aarch64-apple-darwin": "11.0"}
LICENSE = {"openssl": "LICENSE.txt", "libyaml": "License", "curl": "COPYING"}


def sources(target):
    for item in SOURCES:
        if target.endswith("darwin") and item["name"] in ("curl", "zlib"):
            continue
        yield item


def unpack(item, cache, work):
    archive = cache / (item["name"] + ".tar")
    if not archive.is_file():
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=cache) as tmp:
            subprocess.run(["curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                            "--retry", "3", item["url"], "-o", tmp.name], check=True)
            if hashlib.sha256(Path(tmp.name).read_bytes()).hexdigest() != item["sha256"]:
                raise ValueError("Download failed verification for " + item["name"])
            shutil.copyfile(tmp.name, archive)
    with archive.open("rb") as stream:
        if hashlib.sha256(stream.read()).hexdigest() != item["sha256"]:
            raise ValueError("Source cache failed verification for " + item["name"])
        stream.seek(0)
        with tarfile.open(fileobj=stream) as pack:
            src = work / item["name"]
            pack.extractall(src, filter="data")
    single, = src.iterdir()
    return single


def cmake_options(name, prefix, *, schannel=False):
    options = []
    if name == "zlib":
        options += ["-DZLIB_BUILD_TESTING=OFF", "-DZLIB_BUILD_SHARED=OFF"]
    if name == "curl":
        options += ["-DBUILD_CURL_EXE=OFF", "-DBUILD_EXAMPLES=OFF", "-DBUILD_STATIC_LIBS=ON",
                    "-DBUILD_LIBCURL_DOCS=OFF", "-DBUILD_MISC_DOCS=OFF",
                    "-DCURL_USE_PKGCONFIG=OFF",
                    "-DCURL_USE_LIBPSL=OFF", "-DCURL_USE_LIBSSH2=OFF", "-DUSE_NGHTTP2=OFF",
                    "-DCURL_ZLIB=OFF", "-DCURL_ZSTD=OFF", "-DCURL_BROTLI=OFF", "-DUSE_LIBIDN2=OFF"]
        options += [f"-DCURL_DISABLE_{name}=ON" for name in
                    "DICT FILE FTP GOPHER IMAP IPFS LDAP LDAPS MQTT NETRC POP3 RTSP SMTP TELNET TFTP WEBSOCKETS".split()]
        if schannel:
            options += ["-DCURL_USE_OPENSSL=OFF", "-DCURL_USE_SCHANNEL=ON"]
        else:
            options += ["-DCURL_USE_OPENSSL=ON", "-DOPENSSL_USE_STATIC_LIBS=TRUE",
                        "-DOPENSSL_ROOT_DIR=" + str(prefix), "-DCURL_CA_FALLBACK=ON",
                        "-DCURL_CA_BUNDLE=none", "-DCURL_CA_PATH=none"]
    return options


class Toolchain:
    def __init__(self, args):
        self.target = args.target
        self.macos = self.target.endswith("darwin")
        arch = self.target.split("-")[0]
        self.arch = "arm64" if self.macos and arch == "aarch64" else arch
        self.prefix = args.prefix.resolve() if args.prefix else None
        self.jobs = str(args.jobs)
        self.env = os.environ.copy()
        # Keep the caller's development headers and static archives out of
        # release objects, including when a separate sysroot is selected.
        for name in ("CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS", "CPATH",
                     "C_INCLUDE_PATH", "LIBRARY_PATH", "PKG_CONFIG_PATH", "SDKROOT"):
            self.env.pop(name, None)
        self.cc = shutil.which(args.cc)
        if not self.cc:
            raise ValueError(f"Missing Clang compiler {args.cc}")
        self.env["CC"] = self.cc
        self.cmake = ["-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
                      "-DBUILD_SHARED_LIBS=OFF", "-DCMAKE_INSTALL_LIBDIR=lib",
                      "-DBUILD_TESTING=OFF"]
        if self.prefix:
            self.cmake.append("-DCMAKE_INSTALL_PREFIX=" + str(self.prefix))
        self.flags = []
        self.sysroot = None
        if self.macos:
            if platform.system() != "Darwin":
                raise ValueError("Build Apple dependencies on macOS with Xcode Command Line Tools")
            # The upstream LLVM driver need not discover the Xcode SDK on
            # its own. Resolve it once for Clang, OpenSSL and both CMake builds.
            root = Path(subprocess.check_output(
                ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"], env=self.env, text=True,
            ).strip())
            if not root.is_absolute() or not (root / "usr/include/stdio.h").is_file():
                raise ValueError("The selected Xcode installation has no macOS SDK")
            self.sysroot = root
            self.env["SDKROOT"] = str(root)
            minimum = MACOS_MIN[self.target]
            self.env["MACOSX_DEPLOYMENT_TARGET"] = minimum
            self.cmake += ["-DCMAKE_OSX_ARCHITECTURES=" + self.arch,
                           "-DCMAKE_OSX_SYSROOT=" + str(root), "-DCMAKE_OSX_DEPLOYMENT_TARGET=" + minimum]
            self.flags += ["-arch", self.arch, "-mmacosx-version-min=" + minimum, "-isysroot", str(root)]
        elif args.sysroot:
            root = args.sysroot.resolve()
            self.sysroot = root
            self.cmake += ["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=" + arch,
                           "-DCMAKE_SYSROOT=" + str(root), "-DCMAKE_C_COMPILER_TARGET=" + self.target,
                           "-DCMAKE_C_COMPILER_EXTERNAL_TOOLCHAIN=" + str(root / "usr"),
                           "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld"]
            self.flags += ["--target=" + self.target, "--sysroot=" + str(root),
                           "--gcc-toolchain=" + str(root / "usr"), "-fuse-ld=lld", "-Qunused-arguments"]
            for tool in ("AR", "RANLIB", "NM"):
                path = shutil.which("llvm-" + tool.lower())
                if not path:
                    raise ValueError("LLVM tools are required for cross builds")
                self.env[tool] = path
                self.cmake.append("-DCMAKE_" + tool + "=" + path)
        elif platform.system() != "Linux" or platform.machine() != arch:
            raise ValueError("A Linux cross build needs --sysroot")

    def run(self, cwd, *args, extra=None):
        subprocess.run(args, cwd=cwd, check=True, env={**self.env, **(extra or {})})

    def build_openssl(self, src):
        # OpenSSL records the compiler invocation, module directories and
        # build date in libcrypto. Keep temporary paths out of those strings.
        flags = ["-O2", "-fPIC", *self.flags]
        if self.sysroot:
            (src.parent / "sysroot").symlink_to(self.sysroot, target_is_directory=True)
            flags = [s.replace(str(self.sysroot), "../sysroot") for s in flags]
        cc = Path(self.cc)
        env = {"CC": cc.name, "PATH": str(cc.parent) + os.pathsep + self.env["PATH"],
               "SOURCE_DATE_EPOCH": str(int((src / "VERSION.dat").stat().st_mtime))}
        self.run(src, "perl", "Configure", TARGETS[self.target], "no-shared", "no-module",
                 "no-tests", "no-apps", "no-docs", "no-autoload-config", "threads",
                 "--prefix=/usr", "--libdir=lib", "--openssldir=/etc/ssl",
                 extra={**env, "CFLAGS": " ".join(flags)})
        self.run(src, "make", "-j" + self.jobs, "build_libs", extra=env)
        stage = src.parent / "staged"
        self.run(src, "make", "DESTDIR=" + str(stage), "install_dev", extra=env)
        shutil.copytree(stage / "usr", self.prefix, dirs_exist_ok=True, symlinks=True)

    def build_cmake(self, src, name):
        options = cmake_options(name, self.prefix)
        build = src.parent / "build"
        self.run(src, "cmake", "-S", src, "-B", build, *self.cmake, *options)
        self.run(src, "cmake", "--build", build, "-j", self.jobs)
        self.run(src, "cmake", "--install", build)


def arguments(description, *, archives=True):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--prefix", required=archives, type=Path)
    parser.add_argument("--sysroot", type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 1))
    return parser


def main():
    parser = arguments(__doc__)
    parser.add_argument("--cache", type=Path, required=True, help="Verified source archives")
    args = parser.parse_args()
    build = Toolchain(args)
    build.prefix.mkdir(parents=True, exist_ok=True)
    if any(build.prefix.iterdir()):
        parser.error("Build into an empty directory")
    notices = build.prefix / "licenses"
    notices.mkdir()
    with tempfile.TemporaryDirectory(dir=build.prefix.parent) as work:
        for item in sources(args.target):
            name = item["name"]
            src = unpack(item, args.cache, Path(work))
            print(f"Building {name} {item['version']} for {args.target}", flush=True)
            if name == "openssl":
                build.build_openssl(src)
            else:
                build.build_cmake(src, name)
            shutil.copyfile(src / LICENSE.get(name, "LICENSE"), notices / (name + ".txt"))
    (build.prefix / "sources.json").write_text(json.dumps({
        "target": args.target, "sources": list(sources(args.target)),
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
