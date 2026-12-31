"""Read the release version from the same Blood constant as the compiled CLI."""
from pathlib import Path
import re


CONTRACT = Path(__file__).resolve().parents[2] / "apps/cli/blood/src/contract.blood"


def version():
    definitions = re.findall(r"^priv const VERSION: str = (.*)$", CONTRACT.read_text(), re.M)
    if len(definitions) != 1 or not (match := re.fullmatch(r'r##"([0-9]+\.[0-9]+\.[0-9]+)"##', definitions[0])):
        raise ValueError("Expected one numeric CLI version in contract.blood")
    return match[1]


if __name__ == "__main__":
    print(version())
