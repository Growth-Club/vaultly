"""Run all benchmark scenarios and require complete, optimized reports."""
import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import tempfile

from cli_version import version

ROOT = Path(__file__).resolve().parents[2]
CHECKS = {"B01": 9, "B02": 7, "B03": 16, "B04": 23, "B05": 22,
          "B06": 29, "B07": 19, "B08": 12, "B09": 11}
CONTRACTS = {"binary": 1154, "worker": 1246, "image": 1154}


def validate(report, targets, *, platform_only=False):
    if report["optimized"] is not True or report["vaultlyVersion"] != version():
        raise ValueError("Benchmark was built with the wrong flags or version")
    counts = {} if platform_only else CHECKS.copy()
    counts["B10"] = len(targets)
    if [s["id"] for s in report["scenarios"]] != list(counts):
        raise ValueError("Missing, repeated or unexpected scenario")
    for scenario in report["scenarios"]:
        name = scenario["id"]
        checks = scenario["checks"]
        measures = scenario["measures"]
        if not checks or len(checks) != counts[name] or not all(
            c["holds"] is True and c["expected"] == c["actual"] for c in checks
        ):
            raise ValueError(f"Failed or incomplete checks for {name}")
        if any(not math.isfinite(m["value"]) or m["value"] < 0 for m in measures):
            raise ValueError(f"Invalid measurements for {name}")
        if name == "B09":
            tables = scenario["tables"]
            if len(measures) < 11 or [len(t["rows"]) for t in tables] != [5, 5, 3]:
                raise ValueError("Incomplete concurrency measurements")
            for table in tables:
                if (table["columns"][1:] != [f"{n} credentials" for n in [10, 100, 1000, 10000, 50000]]
                        or any(len(row) != 6 for row in table["rows"])):
                    raise ValueError("Missing credential scale measurements")
        if name == "B10":
            values = {m["name"]: m["value"] for m in measures}
            for kind in targets:
                if values.get(kind + ": checks") != CONTRACTS[kind] or kind + ": start until ready" not in values:
                    raise ValueError(f"Short or missing {kind} contract run")
    print(f"Verified {sum(counts.values())} checks in {len(counts)} benchmark scenarios.")


def run(candidate, *, image=None, platform_only=False):
    candidate = candidate.resolve(strict=True)
    targets = [] if platform_only else ["binary", "worker"]
    with tempfile.TemporaryDirectory(prefix="blood-bench-") as directory:
        home = Path(directory)
        out = home / "report"
        env = {"PATH": os.environ["PATH"], "HOME": directory, "XDG_CONFIG_HOME": directory,
               "TMPDIR": directory, "LC_ALL": "C", "CI": "true"}
        cmd = [candidate / "vaultly-bench", "--out", out]
        if platform_only:
            cmd.extend(["--only", "B10"])
        else:
            cmd.extend(["--vaultly", candidate / "vaultly", "--platform", f"binary={candidate / 'vaultly-platform'}",
                        "--platform", "worker=blood"])
        if image:
            if "DOCKER_HOST" in os.environ:
                env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
            targets.append("image")
            cmd.extend(["--platform", "image=" + image])
        subprocess.run(cmd, env=env, cwd=ROOT, check=True, timeout=1800)
        report = json.loads((out / "results.json").read_bytes())
        validate(report, targets, platform_only=platform_only)
        summary = (out / "results.md").read_text()
        if any(f"## {s['id']} {s['title']}" not in summary for s in report["scenarios"]):
            raise ValueError("Incomplete Markdown report")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--image", help="Run only the Platform scenario, against this local image")
    args = parser.parse_args()
    run(args.candidate, image=args.image, platform_only=bool(args.image))
