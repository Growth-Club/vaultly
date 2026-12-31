#!/usr/bin/env python3
"""Embed the phone page as static UTF-8 assets in the standalone CLI."""

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "phone" / "static"
DEST = HERE / "src" / "phone_data.blood"


def render():
    out = ["// Embedded by sync_phone.py.", "namespace vaultly", ""]
    for filename, symbol in [
        ("index.html", "HTML"), ("app.js", "JS"), ("app.css", "CSS"), ("icon.svg", "ICON")
    ]:
        asset = HERE.parent / "phone" / "browser.js" if filename == "app.js" else ASSETS / filename
        content = asset.read_text(encoding="utf-8")
        literal = json.dumps(content, ensure_ascii=False).replace("$", r"\u{24}")
        out.append(f"priv const PHONE_{symbol}: str = {literal}")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    if parser.parse_args().check:
        if DEST.read_text(encoding="utf-8") != render():
            raise SystemExit("Phone page changed. Run python3 sync_phone.py")
    else:
        DEST.write_text(render(), encoding="utf-8")
