"""Build private parity executables. Never copy these into a release archive."""
import json
from pathlib import Path

from build import compile_entry
from native import Toolchain, arguments, sources

PROGRAMS = {
    "vaultly-mcp": "mcp",
    "sim-cli": "cli_simulator",
    "sim-mcp": "simulator",
    "broker-sim": "broker_simulator",
    "phone-sim": "phone_simulator",
    "snapshot-demo": "snapshot_demo",
}


def main():
    parser = arguments(__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--only", choices=PROGRAMS)
    args = parser.parse_args()
    build = Toolchain(args)
    lock = json.loads((build.prefix / "sources.json").read_text())
    if lock != {"target": args.target, "sources": list(sources(args.target))}:
        parser.error("Archive set or architecture differs from the candidate")
    for name, entry in PROGRAMS.items():
        if not args.only or name == args.only:
            print(f"Preparing {name}", flush=True)
            compile_entry(build, entry + ".main", args.out / name)


if __name__ == "__main__":
    main()
