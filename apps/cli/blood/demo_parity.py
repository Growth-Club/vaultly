"""Check every line of the offline walkthrough. Never print a credential or response."""
from pathlib import Path
import json
import re
import subprocess
import sys
import tempfile

from mcp_parity import compare, normalize
from parity import invocation


def demo(exe, step):
    with tempfile.TemporaryDirectory(prefix="vaultly-walkthrough-") as temp:
        root = Path(temp)
        env = {"HOME": temp, "VAULTLY_DIR": str(root / "unused"), "TMPDIR": temp, "NO_COLOR": "1"}
        result = subprocess.run([*invocation(exe), "demo", *(["--step"] if step else [])], env=env, cwd=temp,
                                input="\n" * 7, capture_output=True, text=True, timeout=75)
        assert result.returncode == 0, ("demo failed", result.returncode, len(result.stdout), len(result.stderr))
        assert not list(root.iterdir()), "demo left files in the temporary home"
        output = normalize(result.stdout, temp)
        output = re.sub(r"\b[0-9a-f]{32}\b", "<account>", output)
        output = re.sub(r"<test-store>/[^/\s]+/project\b", "<project>", output)
        assert "for the 10 stored values: none found." in output
        assert output.count("✓ Approved for one use") == 2
        assert output.count("[Enter]") + result.stderr.count("[Enter]") == (7 if step else 0)
        assert len(re.findall(r"(?m)^[1-8]\. ", output)) == 8
        return [result.stderr, *[json.loads(line) if line.startswith("    {") else line
                                 for line in output.splitlines()]]


if __name__ == "__main__":
    rust, blood = (Path(name).resolve(strict=True) for name in sys.argv[1:])
    for step in (False, True):
        compare(demo(rust, step), demo(blood, step), "walkthrough" + (" --step" if step else ""))
