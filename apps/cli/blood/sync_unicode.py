#!/usr/bin/env python3
"""Pack the canonical data of the reference's pinned Unicode 18 dependency.

Run on updates to unicode-normalization. Builds use only the checked-in tables.
"""
import argparse
import base64
import hashlib
from pathlib import Path
import re
import struct


HERE = Path(__file__).resolve().parent
PIN = "950e75c9512eb70a42457bf854ac6a2a26645cc3e80572f21404d3a4427663f3"


def pack(rows):
    return base64.b64encode(b"".join(struct.pack("<I", x) for row in rows for x in row)).decode("ascii")


def generate(source):
    data = (source / "src" / "tables.rs").read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN:
        raise ValueError("expected unicode-normalization 0.1.26 tables")
    text = data.decode("utf-8")

    def numbers(name):
        body = text.split("const " + name + ":", 1)[1].split("= &[", 1)[1].split("];", 1)[0]
        return [int(x, 16) for x in re.findall(r"(?:0x|\\u\{)([0-9A-Fa-f]+)", body)]

    classes = [(n >> 8, n & 255) for n in numbers("CANONICAL_COMBINING_CLASS_KV")]
    chars = numbers("CANONICAL_DECOMPOSED_CHARS")
    raw = numbers("CANONICAL_DECOMPOSED_KV")
    decomposed = list(zip(*[iter(raw)] * 3, strict=True))
    pairs = [(n >> 16, n & 65535, ch) for n, ch in zip(*[iter(numbers("COMPOSITION_TABLE_KV"))] * 2, strict=True)]
    astral = text.split("fn composition_table_astral", 1)[1].split("\n}", 1)[0]
    extra = [int(n, 16) for n in re.findall(r"\\u\{([0-9A-Fa-f]+)", astral)]
    pairs.extend(zip(*[iter(extra)] * 3, strict=True))
    assert all(start + size <= len(chars) and 0 < size <= 4 for _, start, size in decomposed)
    output = [
        "// Unicode 18 canonical forms. See sync_unicode.py and unicode-NOTICE.txt.",
        "namespace vaultly", "",
    ]
    for name, table in [
        ("CLASSES", sorted(classes)), ("CODEPOINTS", [chars]),
        ("BREAKDOWN", sorted(decomposed)), ("PAIRS", sorted(pairs)),
    ]:
        output.append(f'priv const UCD_{name}: str = "{pack(table)}"')
    notices = ["Unicode data from unicode-normalization 0.1.26\n",
               (source / "LICENSE-UNICODE").read_text(), (source / "LICENSE-MIT").read_text()]
    return {"src/unicode_data.blood": "\n".join(output) + "\n", "unicode-NOTICE.txt": "\n".join(notices)}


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
