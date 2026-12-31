"""Compare option parsing with Clap without executing any Vaultly command."""
import argparse
import hashlib
from itertools import combinations
import json
import os
from pathlib import Path
import subprocess
import tempfile

from sync_cli import HERE, arg_spec, export

EXAMPLES = {
    "agent": "agent1", "environment": "test=sample", "uid": "agent1=42",
    "minutes": "10m", "retry": "safe", "time": "2026-06-01T01:02:03Z",
    "days": "7", "ttl": "3600", "u64": "4", "u32": "4", "u16": "4",
}
LIMITS = {
    "u16": 65535, "u32": 4294967295, "u64": 18446744073709551615,
    "ttl": 3162240000, "days": 36500,
}
VARIANTS = {
    "agent": ["bad identity", ".leading", "a" * 64, "a" * 65],
    "minutes": ["366d", "367d", "60s", "0m", "30", "0h", "8h"],
    "time": ["tomorrow", "2026-01-01T00:15:42-05:30", "2026-02-29T12:00:00Z",
             "1969-12-31T23:59:59Z", "2000-02-29T00:00:00Z", "2026-06-01 12:34:56Z",
             "2026-01-01T00:00:00.1234567890Z", "2023-12-31T23:59:60Z", "2025-01-01t12:30:00z"],
    "uid": ["agent", "agent=+7", "bad name=1", "agent=4294967296"],
    "environment": ["other", "a=", "=a", "a=b=c"],
    "retry": ["check_first", "no_advice", "other"],
}


def example(spec):
    if "choices" in spec:
        return spec["choices"][0]
    return EXAMPLES.get(spec["kind"], "sample")


def tokens(spec, value=None, *, short=False, joined=False):
    if value is None:
        value = example(spec)
    if spec.get("position"):
        return [value]
    flag = "-" + spec["short"] if short or not spec.get("long") else "--" + spec["long"]
    if spec["kind"] == "flag":
        return [flag]
    if joined:
        return [flag + ("" if short else "=") + value]
    return [flag, value]


def cases(schema):
    tests = {}
    for cmd in schema["commands"]:
        path = cmd["path"]
        prefix = path.split()
        args = [arg_spec(path, a) for a in cmd["args"]]
        specs = {a["id"]: a for a in args}
        required = {a["id"] for a in args if a.get("required") or a.get("unless")}

        def record(words, variant):
            tests.setdefault(tuple(words), (path or "(root)", variant))

        def render(chosen, replacements=None):
            replacements = replacements or {}
            ordered = sorted((specs[k] for k in chosen), key=lambda a: (a.get("position", 0), a["id"]))
            return prefix + [s for a in ordered for s in replacements.get(a["id"], tokens(a))]

        def resolved(key):
            group = {k for k in required if specs[k].get("unless") != key}
            while key and key not in group:
                group.add(key)
                key = specs[key].get("needed")
            return group

        record(prefix, "bare")
        record([*prefix, "--help"], "help")
        record([*prefix, "--help=yes"], "unexpected value for help")
        record([*prefix, "--version"], "version")
        record([*prefix, "--version=yes"], "unexpected value for version")
        record([*prefix, "-h"], "short help")
        record([*prefix, "-qh"], "joined help")
        record([*prefix, "-hV"], "short help and version")
        record([*prefix, "--", "--help"], "literal help")
        record(["help", *prefix], "help subcommand")
        for word in ("--help", "-h", "--no-color", "-q", "--version", "--", "help"):
            record(["help", *prefix, word], "literal help topic " + word)
        for flag in ("--no-color", "--quiet", "-q"):
            record([*prefix, flag, "--"], "separator after " + flag)
        if cmd["children"]:
            record([*prefix, "help", "help"], "help about help")
            record([*prefix, "help", "help", "help"], "extra help topic")
            for name in cmd["children"]:
                record([*prefix, "help", name, "-h"], "nested help followed by a flag")
        elif prefix:
            for word in ("--help", "-h", "help", "--"):
                record([*prefix, "help", word], "help as a positional")
        record([*prefix, "--unknown-option"], "unknown flag")
        record(render(required), "required arguments")
        record(["-q", *render(required)], "global before subcommand")
        record(["--no-color", *render(required)], "global color flag")
        record(["--quiet", *prefix, "-q", *render(required)[len(prefix):]], "repeat global in subcommand")
        record(["--quiet", *prefix, "-qq", *render(required)[len(prefix):]], "duplicate in subcommand")
        record(["-q", "--no-color", *prefix, "-h"], "global flags and short help")
        record([*render(required), "--"], "separator")
        record([*render(required), "--", "additional"], "extra positional")
        for name in cmd["children"]:
            # Capture suggestion order, group help and a misplaced separator.
            for typo in [name + "x", name[:-1]]:
                if typo and typo not in cmd["children"]:
                    record([*prefix, typo], "similar subcommand")
                    record(["help", *prefix, typo], "similar help subcommand")
            record([*prefix, "--", name], "separator before subcommand")
        for name in cmd["aliases"]:
            record([*prefix[:-1], name], "alias")
            for flag in ("--help", "-h", "-q", "--no-color"):
                record([*prefix[:-1], name, flag], "alias with " + flag)
        for group in cmd["groups"]:
            if group["multiple"] and not group["required"]:
                continue
            for n in range(1, len(group["members"]) + 1):
                for items in combinations(group["members"], n):
                    record(render(required | set(items)), "choice group " + ",".join(items))
        options = [a["id"] for a in args if a.get("long")]
        for first, second in combinations(options, 2):
            selected = resolved(first) | resolved(second)
            selected = {a for a in selected if specs[a].get("unless") not in selected}
            record(render(selected), f"combination {first}/{second}")
        for key, spec in specs.items():
            group = resolved(key)
            record(render(group), key)
            if not spec.get("position") and not spec.get("shared"):
                supplied = tokens(spec)
                for flags in ([], ["-q"], ["--no-color"], ["-q", "--no-color"]):
                    record([*prefix, *flags, *supplied], "isolated option " + key)
                    record([*prefix, *supplied, *flags], "isolated option " + key)
                for child in cmd["children"]:
                    for flag in ("--help", "-h", "--version", "--unknown-option"):
                        record([*prefix, *supplied, child, flag], "parent option " + key)
            record(render(group, {key: tokens(spec) * 2}), "repeated " + key)
            if key in required:
                record(render(required - {key}), "missing " + key)
            if dependency := spec.get("needed"):
                record(render(group - {dependency}), "dependency of " + key)
            for other in spec.get("conflicts", []):
                record(render(group | resolved(other)), f"conflict {key}/{other}")
            if spec.get("short"):
                record(render(group, {key: tokens(spec, short=True)}), "short " + key)
                record(render(group, {key: tokens(spec, short=True, joined=True)}), "joined short " + key)
                record(render(group, {key: ["-" + spec["short"] + "=" + example(spec)]}), "equals short " + key)
            if spec.get("position"):
                for value in ("", "-", "-q", "--unlisted", "café", "a b"):
                    record(render(group, {key: [value]}), "positional " + key)
            if spec.get("long"):
                record(render(group, {key: tokens(spec, joined=True)}), "joined " + key)
                record(render(group, {key: ["--" + spec["long"]]}), "flag only " + key)
                record(render(group, {key: ["--" + spec["long"] + "="]}), "empty " + key)
                if not spec.get("shared") and len(spec["long"]) > 2:
                    bad = "--" + spec["long"][:-1]
                    record([*prefix, bad], "similar long option " + key)
            kind = spec["kind"]
            if kind != "flag" and not spec.get("position"):
                flags = ["--" + spec["long"]] if spec.get("long") else []
                if spec.get("short"):
                    flags.append("-" + spec["short"])
                for flag in flags:
                    for tail in ([], ["sample"], ["--help"], ["--"], ["-q"]):
                        record([*prefix, flag, "--", *tail], "separator after " + flag)
                    for following in ("--unknown-option", "-h", "--no-color"):
                        record([*prefix, flag, following], "missing value before " + following)
                        record([*prefix, flag, "invalid", following], "value before " + following)
                    if kind in ("text", "path") and "choices" not in spec:
                        for value in ("-", " ", "a b", "café", "x=y=z", "--help", "--"):
                            record(render(group, {key: [flag, value]}), "detached value " + key)
                            record(render(group, {key: [flag + "=" + value]}), "attached value " + key)
                if spec.get("short"):
                    record(render(group, {key: ["-q" + spec["short"], example(spec)]}), "grouped short " + key)
            variants = list(VARIANTS.get(kind, []))
            if kind in LIMITS:
                n = LIMITS[kind]
                variants += ["0", "+1", "3x", str(n), str(n + 1)]
                for value in ("+", "-0", "-1", "00", "+0007", "-42", "0.5", " 3", "3 ",
                              "9223372036854775808", "18446744073709551615", "18446744073709551616"):
                    record(render(group, {key: tokens(spec, value, joined=True)}), "numeric boundary " + key)
            if "choices" in spec:
                variants += [*spec["choices"], "unlisted"]
                for choice in spec["choices"]:
                    variants.append(choice + "x")
            if spec.get("trailing"):
                for suffix in [["--", "example", "--json"], ["example", "--flag", "-x"],
                               ["--other"], ["-qx", "--json"], ["-hV"], ["-h"], ["--quiet", "--other"]]:
                    record(render(group, {key: suffix}), "trailing " + key)
            for i, value in enumerate(variants):
                record(render(group, {key: tokens(spec, value)}), f"variant {i} of {key}")
    return tests


def reference(harness):
    build = subprocess.check_output(
        ["cargo", "+stable", "test", "--locked", "-p", "vaultly", "--bin", "vaultly",
         "--no-run", "--message-format=json"], cwd=harness, text=True)
    program, = (row["executable"] for row in map(json.loads, build.splitlines())
                if row.get("executable") and row["target"]["name"] == "vaultly" and row["profile"]["test"])
    return [program, "--exact", "blood_schema::syntax", "--ignored", "--nocapture"]


def protected_diagnostic(reference, words, styled_usage):
    """Expect the precise Clap diagnostic minus an unexpected positional value."""
    if not reference.startswith("error/UnknownArgument|") or not words:
        return reference
    kind, original, usage = reference.split("|", 2)

    def digest(word=None):
        insertion = f" '{word}'" if word is not None else ""
        styled = f" '\x1b[33m{word}\x1b[0m'" if word is not None else ""
        text = (f"error: unexpected argument{insertion} found\n\n{usage}\n\n"
                "For more information, try '--help'.\n")
        terminal = (f"\x1b[1m\x1b[31merror:\x1b[0m unexpected argument{styled} found\n\n{styled_usage}\n\n"
                    "For more information, try '\x1b[1m--help\x1b[0m'.\n")
        return ":".join(hashlib.sha256(s.encode()).hexdigest() for s in (text, terminal))

    # The first excess positional can precede other words. Require the
    # exact Clap message, including punctuation, before removing that word.
    # Never accept the unredacted version or suppress an unknown switch.
    for index, word in enumerate(words):
        if word.startswith("-") and word != "-" and "--" not in words[:index]:
            continue
        if digest(word) == original:
            return f"{kind}|{digest()}|{usage}"
    return reference


def global_cases(tests, expected):
    """Check global flags at every command boundary, including nested help."""
    extra = {}

    def add(path, words, variant):
        key = tuple(words)
        if key not in tests:
            extra.setdefault(key, (path, variant))

    for path in dict.fromkeys(path for path, _ in tests.values()):
        prefix = [] if path == "(root)" else path.split()
        for i in range(len(prefix) + 1):
            for flag in ("--quiet", "--no-color", "-q"):
                for help_flag in ("-h", "--help"):
                    add(path, [*prefix[:i], flag, *prefix[i:], help_flag], "nested help")
            add(path, [*prefix[:i], "--no-color", *prefix[i:], "-qh"], "grouped help")
        for suffix in (["-V"], ["--no-color", "--quiet", "-h"], ["-Vh"], ["-qV"], ["-h", "--help"], ["--help", "-h"]):
            add(path, [*prefix, *suffix], "help and version precedence")
        if prefix:
            for flag in ("-q", "--no-color"):
                add(path, [flag, "help", *prefix], "help path")

    # Only extend successful parses. Leave literal arguments after -- untouched.
    for (words, (path, variant)), result in zip(tests.items(), expected, strict=True):
        if result.startswith(("error/", "@")) or any(w in words for w in ("--", "-q", "--quiet", "--no-color")):
            continue
        depth = 0 if path == "(root)" else len(path.split())
        for i in [*range(depth + 1), len(words)]:
            for flag in ("--no-color", "-q"):
                add(path, [*words[:i], flag, *words[i:]], f"{flag} at position {i} in {variant}")
        if variant == "required arguments" or len(words) == depth:
            add(path, ["--quiet", "--no-color", *words], "two global flags")
            add(path, [*words, "-qh"], "help after required arguments")
    return extra


def classify(program, tests, work):
    # Bound the input and the help text held by each parser invocation.
    words = list(tests)
    results = []
    for start in range(0, len(words), 2500):
        batch = words[start:start + 2500]
        raw = json.dumps(batch, separators=(",", ":")).encode()
        output = subprocess.check_output(program, input=raw, timeout=90, cwd=work,
                                         env={"HOME": str(work), "PATH": os.environ["PATH"]})
        rows = [line[7:] for line in output.decode().splitlines() if line.startswith("SYNTAX ")]
        if len(rows) != len(batch):
            raise ValueError("Incomplete parser output")
        results.extend(rows)
    return results


def compare(tests, rust, blood, work, protected):
    expected = classify(rust, tests, work)
    extra = global_cases(tests, expected)
    expected.extend(classify(rust, extra, work))
    tests = {**tests, **extra}
    omissions = 0
    for i, (words, (path, _)) in enumerate(tests.items()):
        if path in protected:
            safe = protected_diagnostic(expected[i], words, protected[path])
            if safe != expected[i]:
                omissions += 1
                expected[i] = safe
    if not omissions:
        raise ValueError("Missing checks for suppressed positional values")
    actual = classify([blood], tests, work)
    failures = [(case, a, b) for case, a, b in zip(tests.values(), expected, actual, strict=True) if a != b]
    if failures:
        for (path, variant), a, b in failures[:20]:
            if max(len(a), len(b)) > 300:
                index = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                print(f"{path} ({variant}): output differs at character {index}, lengths {len(a)} and {len(b)}")
            else:
                print(f"{path} ({variant}): reference {a}, Blood {b}")
        raise ValueError(f"{len(failures)} of {len(tests)} argument cases differ")
    print(f"Matched {len(tests)} syntax cases with plain and ANSI output across {len({p for p, _ in tests.values()})} CLI paths "
          f"including {omissions} required omissions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path, help="The harness directory created by reference.sh")
    harness = parser.parse_args().harness.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        program = work / "syntax"
        subprocess.run(["blood", "build", "syntax.main", "--release", "--frozen", "-o", program],
                       check=True, cwd=HERE)
        schema = export(harness)
        protected = {cmd["path"]: cmd["usage"] for cmd in schema["commands"]
                     if any(arg["id"] in ("token", "value", "api_key", "email", "account_id", "content")
                            for arg in cmd["args"])}
        compare(cases(schema), reference(harness), program, work, protected)
