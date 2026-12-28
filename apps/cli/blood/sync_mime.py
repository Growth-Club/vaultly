#!/usr/bin/env python3
"""Generate the Pages asset MIME index from the pinned mime_guess 2.0.5 data."""

import argparse
import hashlib
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
PIN = "1e89c58024547606d78e71488f0e027b740613fc22ac5877e24e3851e0f0628b"


def generate(source):
    data = (source / "src" / "mime_types.rs").read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN:
        raise ValueError("expected mime_guess 2.0.5 tables")
    lines = data.decode().split("pub static MIME_TYPES:", 1)[1]
    entries = re.findall(r'\(\s*"([^"]+)",\s*&\[\s*"([^"]+)"', lines)
    if len(entries) != 1408:
        raise ValueError("incomplete MIME table")
    # mime_guess merges successive entries and first_or_octet_stream uses the first.
    preferred = {}
    for ext, mime in entries:
        preferred.setdefault(ext, mime.lower())
    rows = sorted(preferred.items())
    output = ["// See sync_mime.py and mime-NOTICE.txt.", "namespace vaultly", ""]
    for i, name in enumerate(["EXTENSIONS", "TYPES"]):
        text = "|".join(row[i] for row in rows)
        if re.search(r'["\\$]', text):
            raise ValueError("unexpected character in MIME table")
        output.append(f'priv const MIME_{name}: str = "{text}"')
    notice = "MIME data from mime_guess 2.0.5\n\n" + (source / "LICENSE").read_text().rstrip() + "\n"
    return {"src/mime_data.blood": "\n".join(output) + "\n", "mime-NOTICE.txt": notice}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for path, data in generate(args.source).items():
        if args.check:
            if (HERE / path).read_text() != data:
                raise SystemExit(f"regenerate {path}")
        else:
            (HERE / path).write_text(data)


if __name__ == "__main__":
    main()
