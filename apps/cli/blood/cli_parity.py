"""Run the public and agent CLI against disposable stores with inert keychains."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from fixture import fresh_store
from mcp_parity import assert_private, call, compare, exchange, normalize, protocol, verify_audit
from parity import invocation, reference_completion


PUBLIC = ("", "-h", "--help", "help", "--version", "-V", "version", "list -h", "help list", "list --help",
          "cf pages --help", "help receipts show", "receipts show -h", "target --help", "mcp --help",
          "completions bash", "completions zsh", "completions fish", "completions elvish", "completions powershell")
# Only public grammar examples. Do not turn bad syntax into a test of an
# owner operation. These comparisons require empty stdout and an untouched home.
PUBLIC_ERRORS = (
    "--unknown-option", "--help=yes", "nocommand", "help bad", "list --unknown-option",
    "-- list", "lis", "help lis", "trash -- list", "receipts --state", "receipts --state=",
    "audit --caller", "audit --caller=", "receipts --state submittedx", "completions bashx",
    "list --version", "list a b", "list --json --json", "list a --json --json", "list --jsn",
    "list a --foo", "list --json --version", "list -q=3", "list --json=", "list --quiet --json=true",
    "receipts --version", "receipts -n", "receipts -n 3x", "receipts --limit=", "receipts --limit=-1",
    "receipts --limit=+", "receipts -n 18446744073709551616", "receipts --hours=5",
    "receipts --since 0m", "receipts --since tomorrow", "receipts --since 367d", "receipts --retry abc",
    "receipts --from tomorrow", "receipts --summary -n 1", "receipts -n 4 --summary", "receipts --foo=2",
    "history", "history a", "history --json a", "history --json", "history a --other", "inspect --json",
    "completions", "completions foo", "completions bas", "completions --unknown", "completions --",
    "expire --days x", "expire --days 36501", "expire --days=-1", "expire --days 9223372036854775808",
    "expire --days=-9223372036854775809", "capabilities --version", "trash --quiet", "trash",
)

def listing_cases(seed):
    inspect = 0 if seed else 1
    return (("list", 0), ("list --json", 0), ("list --quiet", 0), ("list missing", 0),
            ("list missing --json", 0), ("list app", 0), ("list app -q", 0), ("-q list app --json", 0),
            ("inspect app --json", inspect), ("inspect app", inspect), ("inspect missing --json", 1))


# Both programs share the same store and agent identity in each group.
# Keep independent groups below the default 60 operations per minute, even
# when the whole comparison runs in seconds. A scan charges once per vault.
HISTORY = (("history app ALPHA", 0), ("history app ALPHA --json", 0), ("history app MISSING", 0),
           ("diff app second", 0), ("diff app second --json", 0), ("diff app app", 0), ("diff missing second", 0))
EXPIRY = (("stats --json", 0), ("stats", 0), ("-q stats", 0), ("expire", 0),
          ("expire --json", 0), ("expire --days 0", 0))
TRASH = (("trash list --json", 0), ("trash list", 0), ("trash list app --json", 2),
         ("trash list --vault app --json", 0), ("trash restore app MISSING --json", 1),
         ("status --json", 0), ("status", 0))
HEALTH = (("health", 0), ("health --all", 0), ("health --json", 0), ("health app --json", 0),
          ("health missing", 0), ("sync status", 0), ("sync status --json", 0), ("rotate app MISSING", 1),
          ("rotate second CLOUDFLARE_API_TOKEN", 1), ("rotate app --expired", 1),
          ("rotate app", 1), ("rotate app ALPHA --length 3", 1))


def color_mode(env, enabled):
    if enabled:
        env = {**env, "CLICOLOR_FORCE": "1"}
        env.pop("NO_COLOR", None)
    return env


def rotations(rust, blood, *, color=False, linked=False):
    """Compare receipts and date handling without reading a value back, also in a store behind a link."""
    actions = ("rotate app ALPHA", "rotate app --expired --no-expiry", "rotate app ABSENT --create",
               "rotate app ABSENT --ttl 1800 -q", "rotate app ABSENT -sql64", "history app ABSENT --json",
               "rotate second --expired", "rotate second GAMMA --expires 2099-05-01T12:15:00Z",
               "rotate second GAMMA --no-expiry", "rotate app ALPHA --at-provider invalid --json")
    outputs = []
    for exe in (rust, blood):
        with tempfile.TemporaryDirectory(prefix="vaultly-cli-rotate-") as d:
            home = Path(d)
            env = color_mode(fresh_store(home), color)
            private = seed_values(rust.with_name("vaultly-mcp"), env)
            if linked:
                (home / "store").rename(home / "disk")
                (home / "store").symlink_to(home / "disk")
            # The provider syntax error is local and both references reject it before any request.
            data = [invoke(exe, env, args, private) for args in actions]
            assert [row["exit"] for row in data] == [0] * 9 + [1]
            outputs.append(normalize(data, env["VAULTLY_DIR"]))
            verify_audit(env)
    compare(*outputs, "local CLI rotations")


def invoke(binary, env, args, private=(), stdin=b"", *, cwd=None):
    assert env["VAULTLY_DIR"] == str(Path(env["HOME"]) / "store")
    assert not set(env) & {"VAULTLY_HUMAN_MODE", "VAULTLY_AGENT_MODE", "VAULTLY_ALLOW_KEYCHAIN"}
    words = args.split() if isinstance(args, str) else args
    run = subprocess.run([*invocation(binary), *words], cwd=cwd or env["HOME"], env=env, capture_output=True, input=stdin, timeout=60)
    assert_private(run.stdout + run.stderr, [*private, env.get("VAULTLY_MASTER_PASSWORD", "")])
    out = run.stdout.decode()
    if "--json" in words and out:
        out = json.loads(out)
    return {"exit": run.returncode, "out": out, "err": run.stderr.decode()}


def isolated(home):
    return {"HOME": str(home), "VAULTLY_DIR": str(home / "store"), "NO_COLOR": "1"}


def public(rust, blood):
    with tempfile.TemporaryDirectory(prefix="vaultly-usage-") as d:
        home = Path(d)
        env = isolated(home)
        a, b = [{args: invoke(exe, env, args) for args in PUBLIC} for exe in (rust, blood)]
        for args in PUBLIC:
            if args.startswith("completions "):
                b[args]["out"] = reference_completion(b[args]["out"])
        compare(a, b, "public CLI")
        failures = [{args: invoke(exe, env, args) for args in PUBLIC_ERRORS} for exe in (rust, blood)]
        for results in failures:
            assert all(row["exit"] == 2 and not row["out"] and row["err"] for row in results.values())
        compare(*failures, "CLI usage diagnostics")
        assert not (home / "store").exists()


def seed_values(mcp, env):
    private = [secrets.token_hex(28) for _ in range(6)]
    actions = []
    for i, (vault, name) in enumerate([("app", "ALPHA"), ("app", "BETA"), ("app", "ALPHA"),
                                       ("second", "ALPHA"), ("second", "GAMMA"), ("second", "CLOUDFLARE_API_TOKEN")]):
        args = {"vaultName": vault, "key": name, "value": private[i]}
        if name == "BETA":
            args["expiresAt"] = "2008-02-01T00:00:00Z"
        if name == "GAMMA":
            args["ttlSeconds"] = 86400
        actions.append(call(i, "vault_add", args))
    out = exchange(mcp, Path(env["HOME"]), env, actions, private)
    if any(row["result"].get("isError") for row in out):
        raise AssertionError("Could not create synthetic metadata")
    return private


def agent_tests(rust, blood, cases, *, seed=True, color=False):
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-") as d:
        home = Path(d)
        env = fresh_store(home)
        private = seed_values(rust.with_name("vaultly-mcp"), env) if seed else []
        env = color_mode(env, color)
        outputs = [[], []]
        for command, expected in cases:
            for i, exe in enumerate([rust, blood]):
                result = invoke(exe, env, command, private)
                assert result["exit"] == expected, (command, i, result["exit"], expected)
                if expected == 0 and "--json" in command.split():
                    assert isinstance(result["out"], (list, dict)), (command, i)
                if color:
                    text = result["out"] if isinstance(result["out"], str) else ""
                    styled = "\x1b[" in text + result["err"]
                    assert styled == ("--no-color" not in command and "--json" not in command), (command, i)
                outputs[i].append(result)
        counters = json.loads((home / "store" / "rate-limit.json").read_bytes())
        assert 0 < len(counters["cli-agent"]) < 60, "Agent comparison exhausted the fixture's rate limit"
        compare(*outputs, "agent CLI with color" if color else "agent CLI")
        verify_audit(env)


def colored_reports(rust, blood):
    # Keep each group on its own rate window. Avoid audit queries that include
    # the previous command, since these comparisons share a disposable store.
    groups = (
        (("list", 0), ("list app", 0), ("list missing", 0), ("inspect app", 0),
         ("inspect missing", 1), ("--no-color list", 0), ("list --json", 0)),
        (("history app MISSING", 0), ("diff app second", 0), ("diff app app", 0),
         ("diff missing second", 0), ("trash list", 0), ("trash list --vault app", 0)),
        (("stats", 0), ("-q stats", 0), ("expire", 0), ("expire --days 0", 0),
         ("status", 0), ("--no-color status", 0), ("status --json", 0)),
        (("health", 0), ("health --all", 0), ("health --json", 0), ("--no-color health", 0),
         ("audit --after 2100-01-01T12:00:00Z", 0), ("receipts", 0), ("receipts show missing", 1)),
        (("approvals list", 0), ("cf list", 0), ("agent list", 0), ("agent inspect cli-agent", 0),
         ("policy list", 0), ("policy explain vault_keys --vault app", 0), ("policy explain cf_write --vault app", 0),
         ("agent inspect --vault missing", 2), ("audit --after bad", 2)),
        (("doctor", 0), ("-q doctor", 0), ("doctor --json", 0), ("keychain status", 0),
         ("rotate app", 1), ("rotate app ALPHA --length 3", 1), ("list --json", 0)),
    )
    for cases in groups:
        agent_tests(rust, blood, cases, color=True)
    agent_tests(rust, blood, (("list", 0), ("stats", 0), ("expire", 0), ("diff app second", 0)),
                seed=False, color=True)
    with tempfile.TemporaryDirectory(prefix="vaultly-uninitialized-") as directory:
        env = color_mode(isolated(Path(directory)), True)
        results = [invoke(exe, env, "list") for exe in (rust, blood)]
        compare(*results, "uninitialized CLI with color")
        assert results[1]["exit"] == 1 and "\x1b[" in results[1]["err"]


def locked_tests(rust, blood):
    outputs = [[], []]
    for i, exe in enumerate([rust, blood]):
        with tempfile.TemporaryDirectory(prefix="vaultly-locked-") as d:
            home = Path(d)
            for args in ("list", "list app", "inspect app"):
                outputs[i].append(invoke(exe, isolated(home), args))
        with tempfile.TemporaryDirectory(prefix="vaultly-no-unlock-") as d:
            home = Path(d)
            env = fresh_store(home)
            for pw in (None, "", secrets.token_hex(21)):
                changed = env.copy()
                if pw is None:
                    changed.pop("VAULTLY_MASTER_PASSWORD")
                else:
                    changed["VAULTLY_MASTER_PASSWORD"] = pw
                outputs[i].append(invoke(exe, changed, "list app --json"))
    compare(*outputs, "locked CLI")
    assert all(item["exit"] == 1 and not item["out"] for item in outputs[1])


def rate_windows(rust, blood):
    """CLI invocations share a file, while the server keeps its own window."""
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-rates-") as d:
        home = Path(d)
        env = fresh_store(home)
        counter = home / "store" / "rate-limit.json"
        outputs = []
        for count, exe in enumerate((rust, blood), 1):
            result = invoke(exe, env, "list --json")
            assert result["exit"] == 0 and isinstance(result["out"], dict)
            data = counter.read_bytes()
            assert len(json.loads(data)["cli-agent"]) == count
            replies = exchange(exe, home, env, [call(1, "vault_list", {})], flags=["mcp"])
            assert len(replies) == 1 and "result" in replies[0] and not replies[0]["result"].get("isError")
            assert counter.read_bytes() == data
            outputs.append(normalize([result, replies[0]], env["VAULTLY_DIR"]))
        compare(*outputs, "CLI and MCP rate windows")
        verify_audit(env)


def embedded_server(rust, blood):
    for flags in (["mcp"], ["mcp", "--agent", "test-reader"]):
        with tempfile.TemporaryDirectory(prefix="vaultly-cli-mcp-") as d:
            home = Path(d)
            env = fresh_store(home)
            rows = protocol()
            a, b = [normalize(exchange(exe, home, env, rows, flags=flags), env["VAULTLY_DIR"])
                    for exe in (rust, blood)]
            compare(a, b, "embedded CLI MCP")
            verify_audit(env)


LOGS = ("audit --verify --json", "audit --caller agent --vault app --lines 2 --json",
        "audit --vault absent --json", "audit --after 2100-01-01T12:00:00Z",
        "audit --caller human --json", "audit --after bad", "audit -n 1", "audit --verify -n 0 --json",
        "receipts", "receipts --json", "receipts --summary", "receipts --summary --json",
        "receipts --state denied --json", "receipts --vault app --operation deploy", "receipts --since 7d",
        "receipts --retry no_advice --agent cli-agent", "receipts --limit 0 --json",
        "receipts --before 2010-01-01T00:00:00Z --from 2020-01-01T00:00:00Z --json",
        "receipts show missing --json", "receipts --summary show missing")


def logs(rust, blood):
    """Start both CLIs at the same chain head. Audit queries may themselves be audited."""
    import shutil
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-ledger-") as d:
        home = Path(d)
        env = fresh_store(home)
        private = seed_values(rust.with_name("vaultly-mcp"), env)
        outputs = []
        for i, exe in enumerate([rust, blood]):
            dest = home / str(i)
            dest.mkdir()
            shutil.copytree(home / "store", dest / "store")
            test = {**env, **isolated(dest)}
            data = [invoke(exe, test, args, private) for args in LOGS]
            verify_audit(test)
            outputs.append(normalize(data, test["VAULTLY_DIR"]))
        compare(*outputs, "audit and receipt CLI")
        assert outputs[1][0]["out"]["ok"]
        assert outputs[1][2]["exit"] == 1


def projects(rust, blood, *, color=False):
    outputs = []
    for exe in (rust, blood):
        with tempfile.TemporaryDirectory(prefix="vaultly-cli-project-") as d:
            home = Path(d)
            env = color_mode(fresh_store(home), color)
            private = seed_values(rust.with_name("vaultly-mcp"), env)
            data = []
            for cmd in ("project check --json", "project init --env qa=app --env qa=second",
                        "project init --env qa=app --env prod=second --name fixture", "project check",
                        "project check qa --json", "project diff prod qa --json", "project check unknown",
                        "project diff qa missing", "project init --env qa=app"):
                data.append(invoke(exe, env, cmd, private))
            path = home / "vaultly.json"
            data.append(path.read_text())
            (home / ".env.example").write_text("BETA=\nALPHA=\nDELTA=\n")
            path.unlink()
            data.append(invoke(exe, env, "project init --env qa=app --env prod=second --name fixture -q", private))
            data.append(path.read_text())
            data.append(invoke(exe, env, "project check --json", private))
            assert data[-1]["exit"] == 1
            outputs.append(normalize(data, d))
            verify_audit(env)
    compare(*outputs, "project CLI")


def approvals(rust, blood, *, color=False):
    outputs = []
    for exe in (rust, blood):
        with tempfile.TemporaryDirectory(prefix="vaultly-cli-requests-") as d:
            home = Path(d)
            env = color_mode(fresh_store(home), color)
            private = seed_values(rust.with_name("vaultly-mcp"), env)
            data = []

            def run(command):
                entry = invoke(exe, env, command, private)
                data.append(entry)
                return entry

            for cmd in ("approvals", "approvals list --all --json", "approvals show unknown --json",
                        "approvals cancel missing", "approvals request -- deploy missing",
                        "approvals request -- exec missing watchdog", "approvals request -- list"):
                run(cmd)
            requests = [
                "sync copy --from-vault app --from-key ALPHA --to gitlab:fakes/site --env *",
                "cf sync-github-secret --from-vault app --from-key ALPHA --repo example/site --secret TARGET",
                "cf sync-vercel-env --from-vault app --from-key ALPHA --project site --env TARGET",
                "rotate app ALPHA --at-provider neon:test-project/br-development/application --also BETA",
            ]
            for command in requests:
                result = run("approvals request --reason test -- " + command)
                assert result["exit"] == 0, "synthetic request rejected"
                assert json.loads(result["out"])["status"] == "pending"
            run("approvals request --reason test -- " + requests[0])
            run("approvals list")
            rows = run("approvals list --json")["out"]["requests"]
            assert len(rows) == len(requests)
            for row in rows:
                run("approvals show " + row["id"])
                shown = run("approvals show " + row["id"] + " --json")
                assert shown["out"] == row
                assert run("approvals cancel " + row["id"])["exit"] == 0
            run("approvals cancel " + rows[0]["id"])
            run("approvals list --all --json")
            assert run("approvals list --json")["out"]["requests"] == []
            outputs.append(normalize(data, d))
            verify_audit(env)
    compare(*outputs, "approval CLI")


REPORTS = (
    "agent list", "agent list --json", "agent inspect", "agent inspect --json",
    "agent inspect cli-agent --vault app", "agent inspect mcp-agent --json", "agent inspect --vault missing",
    "policy list", "policy list --json", "policy explain list --vault app", "policy explain deploy --vault app --json",
    "policy explain vault_keys --vault app --json", "policy explain vault_rotate --vault app --json",
    "policy explain read_value --vault app", "policy explain deploy_target_exec --vault app --json",
    "policy explain policy_info --vault app", "policy explain cf_secrets --vault app",
    "policy explain list --target missing --json", "policy explain admin", "policy explain unknown --vault app",
    "policy explain list --agent mcp-agent --vault app", "policy explain cf_write --vault app",
)


def reports(rust, blood):
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-report-") as d:
        home = Path(d)
        env = fresh_store(home)
        private = seed_values(rust.with_name("vaultly-mcp"), env)
        outputs = [[invoke(exe, env, cmd, private) for cmd in REPORTS] for exe in (rust, blood)]
        compare(*(normalize(items, d) for items in outputs), "agent and policy reports")
        verify_audit(env)


def setup(rust, blood, guest_binary=None):
    clients = ("claude-code", "claude", "codex", "cursor", "gemini", "opencode", "vscode", "zed")
    actions = ["mcp install", "mcp install --client vscode --path .vscode/mcp.json",
               "schedule print --vault app", "schedule print --vault app --vault second --format cron --ttl 600",
               "schedule print --vault test --at 7:2", "schedule print --vault app --at 24:00",
               "schedule print --vault app --format cron --at 00:01", "keychain status"]
    actions.extend(f"mcp install --client {client} --agent fixture" for client in clients)
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-setup-") as d:
        home = Path(d)
        env = isolated(home)
        env["VAULTLY_MASTER_PASSWORD"] = secrets.token_hex(22)
        outputs = []
        for exe in (rust, blood):
            # Under user-mode emulation the executable in installation
            # snippets is the guest ELF, while the test starts a launcher.
            reported = guest_binary if exe == blood and guest_binary else exe
            rows = []
            for action in actions:
                result = invoke(exe, env, action)
                result["out"] = result["out"].replace(str(reported), "<binary>")
                rows.append(result)
            outputs.append(rows)
            assert not list(home.iterdir()), "preview modified local files"
        compare(*outputs, "setup CLI")


def diagnostics(rust, blood):
    """The report must never unlock a store or repair permissions as a side effect."""
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-doctor-") as d:
        home = Path(d)
        expected, actual = [], []

        def check(env, cmd, code):
            for exe, entries in ((blood, actual), (rust, expected)):
                result = invoke(exe, env, cmd)
                store = Path(env["VAULTLY_DIR"])
                if (store / "config.json").exists():
                    assert (store / ".queue.lock").exists() and (store / ".write.lock").exists()
                entries.append(result)
                assert result["exit"] == code

        check(isolated(home), "doctor --json", 1)
        check(isolated(home), "doctor", 1)
        assert not list(home.iterdir())
        env = fresh_store(home)
        config = home / "store" / "config.json"
        check(env, "doctor --json", 0)
        check(env, "-q doctor", 0)
        assert {f.name for f in (home / "store").iterdir()} == {"config.json", ".write.lock", ".queue.lock"}
        seed_values(rust.with_name("vaultly-mcp"), env)
        unrelated = home / "store" / "ignore-me"
        unrelated.write_text("fixture")
        unrelated.chmod(0o644)
        check(env, "doctor", 0)
        check(isolated(home), "doctor --json", 0)
        config.chmod(0o640)
        check(env, "doctor --json", 1)
        check(env, "doctor", 1)
        assert config.stat().st_mode & 0o777 == 0o640
        config.chmod(0o600)
        compare(expected, actual, "read-only diagnostics")
        verify_audit(env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("blood", type=Path)
    parser.add_argument("--guest-binary", type=Path, help="Exact guest ELF path for QEMU setup output")
    args = parser.parse_args()
    rust, blood = args.rust.resolve(strict=True), args.blood.resolve(strict=True)
    public(rust, blood)
    locked_tests(rust, blood)
    for seed in (True, False):
        agent_tests(rust, blood, listing_cases(seed), seed=seed)
    for cases in (HISTORY, EXPIRY, TRASH):
        agent_tests(rust, blood, cases)
    rate_windows(rust, blood)
    embedded_server(rust, blood)
    agent_tests(rust, blood, HEALTH)
    colored_reports(rust, blood)
    for color in (False, True):
        rotations(rust, blood, color=color)
        projects(rust, blood, color=color)
        approvals(rust, blood, color=color)
    if sys.platform != "win32":
        rotations(rust, blood, linked=True)
    logs(rust, blood)
    reports(rust, blood)
    setup(rust, blood, args.guest_binary.resolve(strict=True) if args.guest_binary else None)
    diagnostics(rust, blood)


if __name__ == "__main__":
    main()
