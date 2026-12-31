"""Run the deployment commands offline, with stand-ins for every program they start."""
import json
import os
import pty
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
# Built by scripts/blood/release-tool.sh.
TOOL = shutil.which("vaultly-release")
VIEWER, ADMIN = "viewer-fixture", "admin-fixture"
ORIGIN = "https://vaultly-platform.example.workers.dev"
VERSION = json.loads((REPO / "apps/platform/package.json").read_text())["version"]
ACCOUNT, API = "0123456789abcdef" * 2, "api-token-fixture"

# Each stand-in records its arguments, whether a secret reached its arguments
# or environment, and what it was given. Answers come from state.json.
STAND_IN = r'''#!%s
import json, os, sys
from pathlib import Path
home = Path(%r)
state = json.loads((home / "state.json").read_text())
name, args = Path(sys.argv[0]).name, sys.argv[1:]
row = {"program": name, "args": args}
def reply(text, code=0):
    with (home / "calls").open("a") as out:
        out.write(json.dumps(row) + "\n")
    sys.stdout.write(text)
    sys.exit(code)
def live(path, token):
    seen = home / ("seen" + path.replace("/", "_"))
    count = len(seen.read_text()) if seen.exists() else 0
    seen.write_text("x" * (count + 1))
    answers = state["live"][path]
    return answers[min(count, len(answers) - 1)]
row["leaked"] = [k for k in ("PLATFORM_TOKEN", "PLATFORM_ADMIN_TOKEN") if k in os.environ]
key = " ".join(args[:2])
if name == "wrangler":
    if args[0] == "deploy":
        secrets = Path(args[args.index("--secrets-file") + 1])
        row["secrets"] = json.loads(secrets.read_text())
        row["mode"] = oct(secrets.stat().st_mode & 0o777)
        args[args.index("--secrets-file") + 1] = "FILE"
        if "report" in state:
            Path(os.environ["WRANGLER_OUTPUT_FILE_PATH"]).write_text(state["report"])
        reply("", state.get("deploy", 0))
    if key == "secret list":
        names = state["bound"]
        if (home / "removed").exists():
            names = [n for n in names if n != "PLATFORM_ADMIN_TOKEN"]
        reply("banner\n" + json.dumps([{"name": n, "type": "secret_text"} for n in names]) + "\n")
    if key == "secret delete" and not state.get("keep"):
        (home / "removed").touch()
    reply("")
if name == "curl":
    path = args[-1].removeprefix(state["origin"])
    header = next((Path(a[1:]).read_text().strip() for a in args if a.startswith("@")), "")
    code, body = live(path, header)
    row["args"], row["live"], row["header"] = [], path, header
    Path(args[args.index("-o") + 1]).write_text(body)
    reply(str(code))
if name == "gh":
    if key == "secret set":
        row["input"] = sys.stdin.read()
        reply("")
    if key == "secret list":
        reply(json.dumps([{"name": n} for n in state["production" if "--env" in args else "shared"]]))
    if key == "repo view":
        reply("example/project\n")
    if key == "workflow run":
        text = state["runs"][args[2]]
        reply(text, 1 if text == "error" else 0)
    if key == "run watch":
        reply("", state.get("watch", 0))
if name == "vaultly" and args[0] == "list":
    reply(json.dumps({"keys": state["vault"]}))
reply("", state.get("sync", 0) if name == "vaultly" else 0)
'''


def worker_command(folder):
    return [TOOL, "worker", "--blood"], {}


def launch_command(folder, args):
    return [TOOL, "launch", *args], {}


def healthy(**changes):
    live = {"/health": [[200, json.dumps({"status": "ok", "version": VERSION})]],
            "/v1/me": [[200, '{"role":"viewer"}']],
            "/v1/status": [[200, json.dumps({"status": "ok", "version": VERSION})]],
            "/v1/vaults": [[200, '[{"name":"example"}]']]}
    report = json.dumps({"type": "deploy", "worker_name": "vaultly-platform", "targets": [ORIGIN]}) + "\n"
    return {"origin": ORIGIN, "report": report, "bound": ["PLATFORM_TOKEN"], "live": live, **changes}


def answers(path, *replies):
    state = healthy()
    state["live"][path] = [list(item) for item in replies]
    return state


def run(folder, state, command, env, typed=None):
    """Return the exit code, combined output and recorded calls of one command."""
    (folder / "bin").mkdir()
    for name in ("wrangler", "curl", "gh", "vaultly"):
        program = folder / "bin" / name
        program.write_text(STAND_IN % (sys.executable, str(folder)))
        program.chmod(0o700)
    (folder / "state.json").write_text(json.dumps(state))
    (folder / "tmp").mkdir()
    app = folder / "checkout/apps/platform"
    (app / "target/blood").mkdir(parents=True)
    (app / "target/blood/worker.wasm").write_bytes(b"\0asm\1\0\0\0")
    shutil.copy(REPO / "apps/platform/package.json", app)
    (folder / "checkout/apps/cli/blood").mkdir(parents=True)
    (folder / "checkout/apps/cli/blood/native.lock.json").touch()
    (folder / "checkout/workspace.blood").touch()
    argv, extra = command
    env = {"PATH": f"{folder / 'bin'}:/usr/bin:/bin", "HOME": str(folder), "TMPDIR": str(folder / "tmp"), **env, **extra}
    if typed is None:
        done = subprocess.run(argv, cwd=app, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=50)
        code, output = done.returncode, done.stdout + done.stderr
    else:
        code, output = terminal(argv, app, env, typed)
    calls = folder / "calls"
    rows = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return code, output, rows, sorted(item.name for item in (folder / "tmp").iterdir())


def terminal(argv, folder, env, typed):
    """Answer each hidden prompt on a real terminal and return what it displayed."""
    pid, master = pty.fork()
    if pid == 0:
        os.chdir(folder)
        os.execve(argv[0], argv, env)
    text, typed, deadline = b"", list(typed), time.monotonic() + 40
    try:
        while time.monotonic() < deadline:
            try:
                data = os.read(master, 4096)
            except OSError:
                break
            if not data:
                break
            text += data
            if typed and text.count(b"(hidden): ") > 0 and text.endswith(b"(hidden): "):
                os.write(master, typed.pop(0).encode() + b"\n")
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), text.decode()
    finally:
        os.close(master)


TOKENS = {"PLATFORM_TOKEN": VIEWER}
WORKER_CASES = {
    "viewer only": (healthy(), TOKENS),
    "both tokens": (healthy(bound=["PLATFORM_TOKEN", "PLATFORM_ADMIN_TOKEN"]), {**TOKENS, "PLATFORM_ADMIN_TOKEN": ADMIN}),
    "old admin token removed": (healthy(bound=["PLATFORM_ADMIN_TOKEN", "PLATFORM_TOKEN"]), TOKENS),
    "admin token cannot be removed": (healthy(bound=["PLATFORM_ADMIN_TOKEN", "PLATFORM_TOKEN"], keep=True), TOKENS),
    "admin token missing": (healthy(), {**TOKENS, "PLATFORM_ADMIN_TOKEN": ADMIN}),
    "viewer token missing": (healthy(bound=[]), TOKENS),
    "no tokens": (healthy(), {}),
    "equal tokens": (healthy(), {**TOKENS, "PLATFORM_ADMIN_TOKEN": VIEWER}),
    "deploy failed": (healthy(deploy=1), TOKENS),
    "no address reported": (healthy(report='{"type":"deploy","worker_name":"other"}\n'), TOKENS),
    "foreign address": (healthy(report=json.dumps({"type": "deploy", "worker_name": "vaultly-platform",
                                                   "targets": ["https://example.invalid"]}) + "\n"), TOKENS),
    "slow start": (answers("/health", (503, ""), (200, json.dumps({"status": "ok", "version": VERSION}))), TOKENS),
    "other version": (answers("/health", (200, '{"status":"ok","version":"0.0.0"}')), TOKENS),
    "redirect": (answers("/v1/me", (302, "")), TOKENS),
    "wrong role": (answers("/v1/me", (200, '{"role":"admin"}')), TOKENS),
}
WORKER_PASSES = {"viewer only", "both tokens", "old admin token removed", "slow start"}

ALL = ["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN", "PLATFORM_TOKEN"]
RUNS = {name: f"https://github.com/example/project/actions/runs/{number}\n"
        for name, number in (("deploy-web.yml", 11), ("deploy-worker.yml", 12))}


def github(**changes):
    return {"production": ALL, "shared": [], "runs": RUNS, "vault": [], **changes}


LAUNCH_CASES = {
    "configured": (github(), [], None),
    "chosen repository": (github(runs={k: v.replace("example/project", "a/b") for k, v in RUNS.items()}), ["--repo", "a/b"], None),
    "bad repository": (github(), ["--repo", "a b/c"], None),
    "from the vault": (github(production=ALL[2:], vault=ALL[:2]), ["--vault", "example"], None),
    "vault without a key": (github(production=ALL[2:], vault=ALL[:1]), ["--vault", "example"], None),
    "sync refused": (github(production=ALL[2:], vault=ALL[:2], sync=1), ["--vault", "example"], None),
    "no terminal": (github(production=[]), [], None),
    "typed": (github(production=[], shared=ALL[:1]), [], [ACCOUNT, API, VIEWER]),
    "typed badly": (github(production=[]), [], ["not-an-account"]),
    "dispatch refused": (github(runs={**RUNS, "deploy-web.yml": "error"}), [], None),
    "no run address": (github(runs={**RUNS, "deploy-worker.yml": "queued"}), [], None),
    "run failed": (github(watch=1), [], None),
}
LAUNCH_PASSES = {"configured", "chosen repository", "from the vault", "typed"}


def collect(worker=worker_command, launch=launch_command):
    """Run all cases at once. Failed live checks wait between their attempts."""
    def one(item):
        kind, name = item
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            if kind == "worker":
                state, env = WORKER_CASES[name]
                return run(folder, state, worker(folder), env)
            state, args, typed = LAUNCH_CASES[name]
            return run(folder, state, launch(folder, args), {}, typed)

    # pty.fork must not run while other threads hold locks.
    typed = [("launch", name) for name, case in LAUNCH_CASES.items() if case[2]]
    found = {item: one(item) for item in typed}
    others = [("worker", name) for name in WORKER_CASES] + [("launch", name) for name in LAUNCH_CASES]
    others = [item for item in others if item not in found]
    with ThreadPoolExecutor(8) as pool:
        found.update(zip(others, pool.map(one, others)))
    return found


class Deployment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert TOOL, "Put vaultly-release on PATH"
        cls.found = collect()

    def test_exit_codes_and_clean_up(self):
        for (kind, name), (code, output, _, left) in self.found.items():
            with self.subTest(kind=kind, case=name):
                passes = WORKER_PASSES if kind == "worker" else LAUNCH_PASSES
                self.assertEqual(code == 0, name in passes, output)
                self.assertEqual(left, [])

    def test_secrets_stay_out_of_arguments_environments_and_output(self):
        for (kind, name), (_, output, calls, _) in self.found.items():
            with self.subTest(kind=kind, case=name):
                for secret in (VIEWER, ADMIN, ACCOUNT, API):
                    self.assertNotIn(secret, output)
                    self.assertNotIn(secret, json.dumps([row["args"] for row in calls]))
                self.assertFalse(any(row["leaked"] for row in calls))
                for row in calls:
                    self.assertEqual(row.get("mode", "0o600"), "0o600")

    def steps(self, kind, name):
        return [" ".join([row["program"], *row["args"]]) for row in self.found[kind, name][2]]

    def test_worker_steps(self):
        deploy = "wrangler deploy cloudflare/blood.mjs --secrets-file FILE"
        migrate = "wrangler d1 migrations apply vaultly-platform --remote"
        listed = "wrangler secret list --format json"
        self.assertEqual(self.steps("worker", "viewer only"), [deploy, migrate, listed, listed] + ["curl"] * 4)
        self.assertEqual(self.steps("worker", "both tokens"), [deploy, migrate, listed] + ["curl"] * 4)
        removal = [deploy, migrate, listed, "wrangler secret delete PLATFORM_ADMIN_TOKEN", listed]
        self.assertEqual(self.steps("worker", "old admin token removed"), removal + ["curl"] * 4)
        self.assertEqual(self.steps("worker", "admin token cannot be removed"), removal)
        self.assertEqual(self.steps("worker", "deploy failed"), [deploy])
        for name in ("no tokens", "equal tokens"):
            self.assertEqual(self.steps("worker", name), [])
        self.assertEqual(self.found["worker", "both tokens"][2][0]["secrets"],
                         {"PLATFORM_TOKEN": VIEWER, "PLATFORM_ADMIN_TOKEN": ADMIN})
        probes = [(row["live"], row["header"]) for row in self.found["worker", "viewer only"][2] if "live" in row]
        bearer = "Authorization: Bearer " + VIEWER
        self.assertEqual(probes, [("/health", ""), ("/v1/me", bearer), ("/v1/status", bearer), ("/v1/vaults", bearer)])
        health = [row for row in self.found["worker", "other version"][2] if row.get("live") == "/health"]
        self.assertEqual(len(health), 6)

    def test_launch_steps(self):
        listed = ["gh repo view --json nameWithOwner --jq .nameWithOwner",
                  "gh secret list --repo example/project --env production --json name",
                  "gh secret list --repo example/project --json name"]
        runs = [f"gh workflow run {name} --repo example/project --ref main" for name in RUNS]
        watch = [f"gh run watch {n} --repo example/project --exit-status --interval 10" for n in (11, 12)]
        stored = [f"gh secret set {key} --repo example/project --env production" for key in ALL]
        self.assertEqual(self.steps("launch", "configured"), listed + runs + watch)
        self.assertEqual(self.steps("launch", "typed"), listed + stored + runs + watch)
        inputs = [row["input"] for row in self.found["launch", "typed"][2] if "input" in row]
        self.assertEqual(inputs, [ACCOUNT, API, VIEWER])
        self.assertIn("gh secret delete CLOUDFLARE_ACCOUNT_ID", self.found["launch", "typed"][1])
        self.assertEqual(self.steps("launch", "from the vault"), listed + ["vaultly list example --json"] + [
            f"vaultly cf sync-github-secret --from-vault example --from-key {key} --repo example/project "
            f"--secret {key} --env production" for key in ALL[:2]] + runs + watch)
        # Nothing changes remotely when an input is missing or wrong.
        for name in ("vault without a key", "no terminal", "typed badly", "bad repository"):
            self.assertFalse([step for step in self.steps("launch", name) if " set " in step or "sync" in step or " run " in step])
        self.assertEqual(self.steps("launch", "dispatch refused"), listed + runs + watch[1:])


if __name__ == "__main__":
    unittest.main()
