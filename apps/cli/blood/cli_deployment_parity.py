"""Compare CLI deployment decisions, process execution, HTTP and receipts offline."""
import argparse
from pathlib import Path
import tempfile

from cli_parity import invoke
from deployment_parity import Project, Maintenance, Publication, Netlify, Pages, Worker, scope
from fixture import fresh_store
from mcp_parity import assert_private, compare, exchange, normalize, verify_audit
from provider_parity import normalized_durations, provider, test_binary


def execute(site, cli, mcp, commands, *, allow=True, script=None):
    test_binary(cli)
    test_binary(mcp)
    site.calls = []
    if isinstance(site, Publication):
        site.published.unlink(missing_ok=True)
        site.package.write_bytes(site.package_before)
        site.config.write_bytes(site.config_before)
        site.uploaded, site.created, site.polls, site.invalid_call = [], 0, 0, False
    if hasattr(site, "marker"):
        site.marker.unlink(missing_ok=True)
    approvals = [scope(site.target, script)] if allow else []
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-target-") as d, provider(site) as url:
        home = Path(d)
        env = fresh_store(home, approvals=approvals, targets=[site.target], agent="cli-agent")
        env.update(VAULTLY_TEST_PROVIDER=url, VAULTLY_TEST_PROGRAMS=str(site.programs))
        seeded = exchange(mcp, site.repo, env, site.setup(), site.private)
        assert not any(x["result"].get("isError") for x in seeded)
        rows = [invoke(cli, env, cmd, site.private, cwd=site.repo) for cmd in commands]
        verify_audit(env)
        for file in (home / "store").rglob("*"):
            if file.is_file():
                assert_private(file.read_bytes(), (*site.private, env["VAULTLY_MASTER_PASSWORD"]))
        assert not getattr(site, "invalid_call", False)
        ran = [getattr(site, key).is_file() for key in ("marker", "published") if hasattr(site, key)]
        return normalized_durations(normalize(rows, d)), list(site.calls), ran


def scenario(rust, blood, site, commands, **options):
    results = [execute(site, exe, rust.with_name("vaultly-mcp"), commands, **options) for exe in (rust, blood)]
    label = f"{site.kind} {commands[0].split()[0]} {site.mode}"
    compare(results[0][1], results[1][1], label + " HTTP")
    compare(results[0][0], results[1][0], label + " CLI")
    assert results[0][2] == results[1][2]
    return results[1][0]


def registrations(rust, blood):
    with tempfile.TemporaryDirectory(prefix="vaultly-cli-registration-") as d:
        site = Project(Path(d), "pages")
        rows = scenario(rust, blood, site, [
            "target list --json", "target list", "preflight missing --json", "deploy missing", "exec missing watchdog",
            "target adopt --vault test --config wrangler.jsonc --json",
            "target adopt --vault app --config netlify.toml --json",
            "preflight site --json", "exec site watchdog --json", "deploy site --json",
            "approvals request -- deploy site", "approvals request -- exec site watchdog",
            "approvals request -- exec site unknown", "approvals list --json", "receipts --summary --json",
        ], allow=False)
        assert len(rows[0]["out"]) == 1 and rows[7]["exit"] == rows[8]["exit"] == rows[9]["exit"] == 1


def previews(rust, blood):
    for kind, mode in (("worker", "ready"), ("netlify", "locked"), ("pages", "pending"),
                       ("pages", "incomplete"), ("pages", "config_changed"), ("pages", "requirements")):
        with tempfile.TemporaryDirectory(prefix="vaultly-cli-preview-") as d:
            site = Project(Path(d), kind, mode)
            rows = scenario(rust, blood, site, ["preflight site --json", "approvals list --json", "receipts --json"])
            assert rows[1]["out"]["requests"][0]["status"] == "approved"


def scripts(rust, blood):
    for script, mode, flags in (("check:migrations", "ready", ""), ("migrate:apply", "ready", " --confirm APPLY"),
                                ("backup:d1", "confirm", ""), ("watchdog", "failure", "")):
        with tempfile.TemporaryDirectory(prefix="vaultly-cli-maintenance-") as d:
            site = Maintenance(Path(d), "pages", mode, script)
            rows = scenario(rust, blood, site, [f"exec site {script} --json{flags}", "receipts --json"], script=script)
            assert rows[0]["exit"] == int(mode != "ready")


def deployments(rust, blood):
    for fixture, modes in ((Netlify, ("ready", "locked", "unverified", "flagged")),
                           (Worker, ("ready", "unverified", "publish-fail")),
                           (Pages, ("preview", "pending", "skipped", "unreadable"))):
        for mode in modes:
            with tempfile.TemporaryDirectory(prefix="vaultly-cli-publish-") as d:
                site = fixture(Path(d), mode)
                rows = scenario(rust, blood, site, ["deploy site --json", "receipts --json", "approvals list --all --json"])
                if mode in ("pending", "locked", "unreadable"):
                    assert rows[0]["exit"] == 3 and rows[0]["out"]["receipt"]["state"] == "submitted"
                elif mode in ("ready", "preview"):
                    assert rows[0]["exit"] == 0 and rows[0]["out"]["receipt"]["state"] == "succeeded"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("blood", type=Path)
    args = parser.parse_args()
    rust, blood = args.rust.resolve(strict=True), args.blood.resolve(strict=True)
    registrations(rust, blood)
    previews(rust, blood)
    scripts(rust, blood)
    deployments(rust, blood)


if __name__ == "__main__":
    main()
