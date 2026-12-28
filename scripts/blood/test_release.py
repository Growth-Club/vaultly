"""Exercise release selection offline with synthetic Actions responses."""
import json
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

from release import verified


class Selection(unittest.TestCase):
    repo = "example/project"
    sha = "a" * 40
    match = dict(event="push", head_branch="main", head_sha=sha, path=".github/workflows/blood-parity.yml",
                 repository={"full_name": repo}, head_repository={"full_name": repo},
                 status="completed", conclusion="success")

    def choose(self, **changes):
        return verified({"total_count": 1, "workflow_runs": [{**self.match, **changes}]},
                        self.repo, self.sha)

    def test_only_a_completed_main_push_can_qualify(self):
        self.assertTrue(self.choose())
        self.assertFalse(verified({"total_count": 0, "workflow_runs": []}, self.repo, self.sha))
        for status in ["in_progress", "queued", "waiting", "requested", "pending"]:
            self.assertFalse(self.choose(status=status, conclusion=None))
        for result in ["failure", "skipped", "cancelled", "neutral", "timed_out", None]:
            self.assertFalse(self.choose(conclusion=result))

    def test_inconsistent_results_stop_selection(self):
        for changes in ({"head_branch": "other"}, {"head_sha": "b" * 40}, {"event": "pull_request"},
                        {"event": "workflow_dispatch"}, {"path": ".github/workflows/other.yml"},
                        {"repository": {"full_name": "other/project"}},
                        {"head_repository": {"full_name": "fork/project"}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.choose(**changes)
        for response in ({"total_count": 1, "workflow_runs": []},
                         {"total_count": 0, "workflow_runs": [self.match]},
                         {"total_count": 2, "workflow_runs": [self.match, self.match]}):
            with self.assertRaises(ValueError):
                verified(response, self.repo, self.sha)

    def test_cli_pages_and_worker_select_the_exact_commit(self):
        """Exercise the actual selectors with no network client or login on PATH."""
        workflows = Path(__file__).resolve().parents[2] / ".github/workflows"
        cases = [("release", "source", "parity"), ("deploy-web", "build", "source"),
                 ("deploy-worker", "module", "source")]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "output"
            scripts = root / "scripts/blood"
            scripts.mkdir(parents=True)
            shutil.copy(Path(__file__).with_name("release.py"), scripts)
            (root / "python3").symlink_to(sys.executable)
            (root / "git").write_text(
                '#!/bin/sh\ncase "$*" in\n'
                '  "rev-parse HEAD") echo "$CHECKED_OUT" ;;\n'
                '  *) exit 2 ;;\nesac\n')
            (root / "gh").write_text(
                '#!/bin/sh\nprintf "%s\\n" "$@" > request\n'
                'if [ "$RESULT" = error ]; then exit 1; fi\nprintf "%s\\n" "$RESULT"\n')
            for name in ["gh", "git"]:
                (root / name).chmod(0o700)
            request = root / "request"
            command = ["api", "--method", "GET", f"repos/{self.repo}/actions/workflows/blood-parity.yml/runs",
                       "-f", "branch=main", "-f", "event=push", "-f", f"head_sha={self.sha}", "-F", "per_page=1"]
            for name, job, key in cases:
                spec = yaml.safe_load((workflows / (name + ".yml")).read_bytes())["jobs"][job]
                step, = (item for item in spec["steps"] if item.get("id") == key)
                # Only the Worker builds the event SHA. Pages tracks the checkout
                # of main and the CLI follows the resolved tag.
                env = dict(PATH=tmp, GITHUB_REPOSITORY=self.repo, GITHUB_OUTPUT=str(out),
                           GITHUB_STEP_SUMMARY=str(root / "summary"), SHA=self.sha, CHECKED_OUT=self.sha,
                           GITHUB_SHA=self.sha if name == "deploy-worker" else "b" * 40)
                absent = dict(total_count=0, workflow_runs=[])
                scenarios = [(self.match, True), (None, False), ({**self.match, "conclusion": "failure"}, False),
                             ({**self.match, "status": "queued", "conclusion": None}, False),
                             ({**self.match, "head_sha": "c" * 40}, None), ("error", None)]
                for record, allowed in scenarios:
                    reply = absent if record is None else dict(total_count=1, workflow_runs=[record])
                    result = "error" if isinstance(record, str) else json.dumps(reply)
                    if name == "release" and allowed is False:
                        allowed = None
                    with self.subTest(workflow=name, result=record):
                        out.write_text("")
                        request.unlink(missing_ok=True)
                        check = subprocess.run(["/bin/bash", "-e", "-c", step["run"]], cwd=root, timeout=5,
                                               capture_output=True,
                                               env={**env, "RESULT": result})
                        self.assertEqual(request.read_text().splitlines(), command)
                        if allowed is None:
                            self.assertNotEqual(check.returncode, 0)
                            self.assertEqual(out.read_text(), "")
                        else:
                            self.assertEqual(check.returncode, 0)
                            lines = out.read_text().splitlines()
                            if name == "release":
                                self.assertEqual(lines, [])
                            else:
                                prefix = [f"commit={self.sha}"] if name == "deploy-web" else []
                                self.assertEqual(lines, [*prefix, "verified=" + str(allowed).lower()])

    def test_deploy_builds_reject_missing_verification(self):
        workflows = Path(__file__).resolve().parents[2] / ".github/workflows"
        web = yaml.safe_load((workflows / "deploy-web.yml").read_bytes())["jobs"]["build"]
        worker = yaml.safe_load((workflows / "deploy-worker.yml").read_bytes())["jobs"]
        site, = (step for step in web["steps"] if step.get("id") == "site")
        release = worker["deploy"]["steps"][-1]
        self.assertEqual(site["env"]["VERIFIED"], "${{ steps.source.outputs.verified }}")
        self.assertEqual(release["env"]["VERIFIED"], "${{ needs.module.outputs.verified }}")
        self.assertEqual(worker["module"]["outputs"]["verified"], "${{ steps.source.outputs.verified }}")
        self.assertEqual(web["outputs"]["verified"], "${{ steps.source.outputs.verified }}")
        self.assertEqual(site["if"], "steps.source.outputs.verified == 'true'")
        pages = yaml.safe_load((workflows / "deploy-web.yml").read_bytes())["jobs"]
        self.assertEqual(pages["deploy"]["if"], "needs.build.outputs.verified == 'true'")
        self.assertEqual(worker["deploy"]["if"],
                         "github.ref == 'refs/heads/main' && needs.module.outputs.verified == 'true'")
        # Stand-ins only record the intended build steps. No installed npm,
        # third-party code, project scripts or deploy tools are reachable.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "apps/web").mkdir(parents=True)
            commands = root / "commands"
            out = root / "output"
            for executable in ["npm", "bash"]:
                tool = root / executable
                tool.write_text(f'#!/bin/sh\necho "{executable} $*" >> "$COMMANDS"\n')
                tool.chmod(0o700)
            for step, choice, expected, path in [
                (site, "true", ["npm ci --prefix apps/web --ignore-scripts --no-audit --no-fund",
                                "bash apps/web/blood/build.sh"], "path=apps/web/build/blood/site"),
                (site, "false", [], ""),
                (release, "true", ["npm run release:worker -- --blood"], ""),
                (release, "false", [], ""),
                (site, "", [], ""), (release, "", [], ""),
                (site, "unknown", [], ""), (release, "unknown", [], ""),
            ]:
                with self.subTest(step=step["name"], choice=choice):
                    env = dict(PATH=tmp, VERIFIED=choice, COMMANDS=str(commands), GITHUB_OUTPUT=str(out))
                    commands.write_text("")
                    out.write_text("")
                    result = subprocess.run(["/bin/bash", "-e", "-c", step["run"]], cwd=root, env=env,
                                            capture_output=True, timeout=5)
                    self.assertEqual(result.returncode == 0, bool(expected))
                    self.assertEqual(commands.read_text().splitlines(), expected)
                    self.assertEqual(out.read_text().strip(), path)

    def test_signing_and_publication_need_the_verified_build(self):
        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
        jobs = yaml.safe_load(workflow.read_bytes())["jobs"]
        self.assertEqual(set(jobs), {"source", "blood", "attest", "publish"})
        # Without a condition of its own, a job runs only when every job it
        # needs has succeeded. No fallback build exists.
        needs = {"blood": "source", "attest": ["source", "blood"], "publish": ["source", "blood", "attest"]}
        for job, expected in needs.items():
            self.assertEqual(jobs[job]["needs"], expected)
            self.assertNotIn("if", jobs[job])
        self.assertEqual(jobs["blood"]["uses"], "./.github/workflows/blood-parity.yml")
        self.assertEqual(jobs["blood"]["with"]["commit"], "${{ needs.source.outputs.commit }}")
        for job in ("attest", "publish"):
            download, = [entry["with"] for entry in jobs[job]["steps"]
                         if entry.get("uses", "").startswith("actions/download-artifact@")]
            self.assertEqual(download["pattern"], "checked-blood-*")
            self.assertNotIn("run-id", download)

    def test_every_checked_file_reaches_signing_and_publication_unchanged(self):
        workflows = Path(__file__).resolve().parents[2] / ".github/workflows"
        jobs = yaml.safe_load((workflows / "release.yml").read_bytes())["jobs"]
        parity = yaml.safe_load((workflows / "blood-parity.yml").read_bytes())["jobs"]["verified"]
        record, = (step for step in parity["steps"] if step.get("id") == "assets")
        checks = []
        for name in ("attest", "publish"):
            verify, = (step for step in jobs[name]["steps"] if step.get("id") == "files")
            self.assertEqual(verify["env"], {"VERIFIED": "${{ needs.blood.outputs.release_digest }}"})
            checks.append(verify["run"])
        self.assertEqual(checks[0], checks[1])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "result"
            installer = root / "apps/cli/scripts/install-release.sh"
            installer.parent.mkdir(parents=True)
            installer.write_bytes(b"installer")
            dist = root / "dist"
            dist.mkdir()
            for target in ("alpha", "beta", "gamma", "delta"):
                candidate = root / "checked" / f"checked-blood-{target}"
                candidate.mkdir(parents=True)
                for ext in ("tar.gz", "sha256", "cdx.json"):
                    path = candidate / f"vaultly-{target}-v1.2.3.{ext}"
                    path.write_bytes(path.name.encode())
                    shutil.copy(path, dist)
            catalog = candidate / "vaultly-tools-v1.2.3.json"
            catalog.write_bytes(b"catalog")
            shutil.copy(catalog, dist)
            env = {"RUNNER_TEMP": tmp, "GITHUB_OUTPUT": str(out)}
            subprocess.run(["bash", "-c", record["run"]], cwd=root, env=env, check=True, timeout=5)
            digest = out.read_text().strip().removeprefix("digest=")
            self.assertRegex(digest, r"^[a-f0-9]{64}$")

            def accepted(expected=digest):
                run = subprocess.run(["bash", "-c", checks[0]], cwd=root, capture_output=True, timeout=5,
                                     env={"VERIFIED": expected})
                return run.returncode == 0

            self.assertTrue(accepted())
            self.assertFalse(accepted(""))
            self.assertFalse(accepted("a" * 64))
            for file in [installer, *(f for f in dist.iterdir() if f.name != installer.name)]:
                with self.subTest(file=file.name):
                    data = file.read_bytes()
                    file.write_bytes(data + b"!")
                    self.assertFalse(accepted())
                    file.write_bytes(data)
            item = dist / catalog.name
            item.unlink()
            self.assertFalse(accepted())
            item.symlink_to(catalog)
            self.assertFalse(accepted())
            item.unlink()
            shutil.copy(catalog, dist)
            (dist / ".extra").touch()
            self.assertFalse(accepted())


if __name__ == "__main__":
    unittest.main()
