#!/usr/bin/env python3
"""Sync Vaultly's public option grammar, help and shell completions.

Only the reference's command factory is used. No CLI operations run. Blood
parses the arguments and dispatches directly without the reference executable.
"""

import argparse
import base64
import gzip
import json
from pathlib import Path
import re
import subprocess


HERE = Path(__file__).resolve().parent
OUTPUT = HERE / "src/cli_data.blood"
MARKER = "VAULTLY_CLI_SCHEMA "
RULES = {
    ("add", "secret_key"): {"unless": "key"},
    ("agent add", "vault"): {"unless": "all_vaults"},
    ("approvals revoke", "id"): {"unless": "all"},
    ("target accept-migration", "reason"): {"unless": "revoke"},
    ("restore", "backup_password_stdin"): {"needed": "reencrypt"},
    ("rotate", "at_provider"): {"needed": "secret_key"},
    ("rotate", "also"): {"needed": "at_provider"},
    ("rotate", "json"): {"needed": "at_provider"},
    ("cf secrets", "value"): {"needed": "set"},
    ("cf secrets", "value_stdin"): {"needed": "set"},
}
TYPES = {
    "bool": "flag", "usize": "u64", "u64": "u64", "u16": "u16", "u32": "u32",
    "i64": "minutes", "alloc::string::String": "text", "std::path::PathBuf": "path",
    "clap_complete::aot::shells::shell::Shell": "text",
    "vaultly_core::receipt::RetryFilter": "retry",
    "chrono::datetime::DateTime<chrono::offset::utc::Utc>": "time",
    "(alloc::string::String, alloc::string::String)": "environment",
    "(u32, alloc::string::String)": "uid",
}


def export(harness):
    proc = subprocess.run(["cargo", "+stable", "test", "--locked", "-p", "vaultly", "--bin", "vaultly",
                           "blood_schema::export", "--", "--exact", "--ignored", "--nocapture"],
                          cwd=harness, check=True, stdout=subprocess.PIPE)
    return json.loads(next(s.removeprefix(MARKER) for s in proc.stdout.decode().splitlines() if s.startswith(MARKER)))


def arg_spec(path, arg):
    key = arg["id"]
    kind = TYPES[arg["type"]]
    if key == "ttl" and kind == "u64":
        kind = "ttl"
    if path == "expire" and key == "days":
        kind = "days"
    if path in ("mcp", "mcp install") and key == "agent":
        kind = "agent"
    row = {"id": key, "kind": kind, "display": arg["name"], "required": arg["required"],
           "repeat": arg["action"] == "Append", "trailing": arg["trailing"], "hyphens": arg["hyphens"],
           "position": arg["index"], "long": arg["long"], "short": arg["short"], "shared": arg["global"],
           "choices": arg["choices"], "conflicts": arg["conflicts"],
           "fallback": None if kind == "flag" else arg["default"]}
    row.update(RULES.get((path, key), {}))
    return {k: v for k, v in row.items() if v}


def emit(name, options):
    lines = [f"priv fn {name}(key: str) -> str {{", "    match key {"]
    for path, text in options.items():
        if '"#' in text:
            raise ValueError("raw delimiter in schema")
        lines.append(f'        "{path}" => r#"{text}"#,')
    lines.extend(['        _ => "",', "    }", "}", ""])
    return lines


def packed(text):
    raw = text.encode("utf-8")
    compressed = bytearray(gzip.compress(raw, mtime=0))
    compressed[9] = 255
    return base64.b64encode(compressed).decode()


def generate(schema):
    lines = ["// Sync with sync_cli.py. Public CLI definitions, help and shell completions.",
             "namespace vaultly", ""]
    grammar, help_text, scripts = {}, {}, {}
    seen = set()
    for cmd in schema["commands"]:
        path = cmd["path"]
        spec = {key: cmd[key] for key in ("children", "required", "usage", "groups") if cmd[key]}
        spec["args"] = [arg_spec(path, arg) for arg in cmd["args"]]
        for arg in cmd["args"]:
            seen.add((path, arg["id"]))
        for alias in cmd["aliases"]:
            if (path, alias) != ("generate", "gen"):
                raise ValueError("new command alias requires parser support")
        grammar[path] = json.dumps(spec, ensure_ascii=False, separators=(",", ":"))
        for kind in ("help", "short"):
            help_text[kind + " " + path] = packed(cmd[kind])
        if topic := cmd["help_topic"]:
            name = (path + " help").lstrip()
            help_text["help " + name] = packed(topic)
    if not RULES.keys() <= seen:
        raise ValueError("the reference dropped an argument with conditional requirements")
    for shell, body in schema["completions"].items():
        scripts[shell] = packed(body)
    lines.extend(emit("cli_grammar", grammar))
    lines.extend(emit("cli_help_data", help_text))
    lines.extend(emit("cli_completion_data", scripts))
    hints = json.dumps(schema["catalog"], ensure_ascii=False, separators=(",", ":"))
    lines.append(f'priv const TUI_HINTS: str = r#"{packed(hints)}"#')
    widths = schema["widths"]
    lines.extend(["", "// Terminal display widths from unicode-width. See unicode-width-NOTICE.txt.",
                  f"priv const TUI_RANGES: u64 = {len(widths)}",
                  f"priv const TUI_WIDTHS: [u32; {len(widths)}] = ["])
    for start in range(0, len(widths), 12):
        lines.append("    " + ", ".join(map(str, widths[start:start+12])) + ",")
    lines.extend(["]", ""])
    return "\n".join(lines)


def normalized(source):
    # Compare decompressed data even on a host with a different zlib.
    def unpack(match):
        return gzip.decompress(base64.b64decode(match[1], validate=True)).decode()
    return re.sub(r'r#"(H4sI[A-Za-z0-9+/=]+)"#', unpack, source)


def check_dispatch(schema):
    """Require every executable path to have precisely one dispatch arm."""
    source = (HERE / "src/main.blood").read_text()
    seen = set()
    for name in ("cli_entry", "cli_execute"):
        function = source.split(f"priv fn {name}(", 1)[1].split("\n}", 1)[0]
        dispatch = function.split("match cmd.path {", 1)[1].split("\n    }", 1)[0]
        for arm in re.findall(r'^        ("[^"]*"(?:\s*\|\s*"[^"]*")*)\s*=>', dispatch, re.M):
            for path in re.findall(r'"([^"]*)"', arm):
                if path in seen:
                    raise SystemExit(f"duplicate CLI handler for {path!r}")
                seen.add(path)
    # cli_store dispatches a few paths with an early `return` before the
    # match in cli_execute (the emergency `kill` stop must bypass
    # transactions, policy refresh and unlock). Count those guards too.
    store = source.split("priv fn cli_store(", 1)[1].split("\n}", 1)[0]
    for path in re.findall(r'cmd\.path == "([^"]+)"\s*\{\s*return\b', store):
        if path in seen:
            raise SystemExit(f"duplicate CLI handler for {path!r}")
        seen.add(path)
    expected = {cmd["path"] for cmd in schema["commands"] if not cmd["required"]}
    if seen != expected:
        raise SystemExit(f"missing CLI handlers {sorted(expected - seen)}, extra {sorted(seen - expected)}")
    return len(seen)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path, help="The harness directory created by reference.sh")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    schema = export(args.harness.resolve(strict=True))
    count = check_dispatch(schema)
    data = generate(schema)
    if args.check:
        if normalized(OUTPUT.read_text()) != normalized(data):
            raise SystemExit("regenerate cli_data.blood with sync_cli.py")
    else:
        OUTPUT.write_text(data)
    print(f'{len(schema["commands"])} paths, {count} handlers and {len(schema["completions"])} shells verified')


if __name__ == "__main__":
    main()
