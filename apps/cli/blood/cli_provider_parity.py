"""Exercise the two agent CLIs against disposable stores and loopback only."""
import argparse
import json
from pathlib import Path
import secrets
import tempfile

from cli_parity import color_mode, invoke
from fixture import fresh_store
from mcp_parity import assert_private, call, compare, exchange, normalize, verify_audit
from provider_parity import Cloud, Writes, provider, test_binary


class ReadCloud(Cloud):
    def __init__(self):
        super().__init__()
        self.variable = secrets.token_hex(29)
        self.private.append(self.variable)

    def __call__(self, verb, path, headers, body):
        if path == "/accounts/acct/pages/projects/hello":
            valid = headers.get("Authorization") == "Bearer " + self.token
            self.calls.append((verb, path, valid, False))
            if not valid:
                return 403, {}
            return 200, {"result": {"deployment_configs": {
                "production": {"d1_databases": {"DB": {"id": "db1"}},
                               "env_vars": {"VAR": {"type": "plain_text", "value": self.variable},
                                            "HIDDEN": {"type": "secret_text"}, "OLD": False},
                               "kv_namespaces": {"KV": {"namespace_id": "kv1"}},
                               "mystery": {"OBJ": {"unknown": self.variable}, "NONOBJ": True},
                               "ressources": {"café東京": {"name": "public-label"}}},
                "preview": {"r2_buckets": {"IMAGES": {"name": "images"}}}}}}
        return super().__call__(verb, path, headers, body)


READS = ("cf list", "cf list -q", "cf list --json", "cf zones example", "cf zones example --json",
         "cf zones cf-example -q", "cf pages example", "cf pages cf-example --json", "cf versions example hello",
         "cf versions example hello --json", "cf d1 example", "cf d1 example --json", "cf r2 example",
         "cf r2 example --json", "cf kv example", "cf kv example --json", "cf dns list example z1",
         "cf dns list example z1 --json", "cf dns list example unknown", "cf dns list example truncated --json",
         "cf pages-bindings example hello", "cf pages-bindings example hello --json",
         "cf pages-bindings example missing --json", "cf pages-bindings example .", "cf versions example missing",
         "cf zones missing", "cf pages missing --json", "cf versions missing hello", "cf r2 missing")
SOURCE = " --from-vault app --from-key SOURCE"
COPIES = ("sync copy" + SOURCE + " --to gitlab:fakes/site --env * --json",
          "sync copy" + SOURCE + " --to render:srv-hello --name RENAMED",
          "sync copy" + SOURCE + " --to supabase:abcdefghijklmnopqrst",
          "cf sync-vercel-env" + SOURCE + " --project site --target preview --team demo --json",
          "cf sync-vercel-env" + SOURCE + " --project site --env FAIL",
          "sync copy" + SOURCE + " --to render:srv-refuse --json",
          "sync copy" + SOURCE + " --to render:srv-hello --name RENAMED",
          "sync copy" + SOURCE + " --to gitlab:fakes/site --json",
          "cf sync-github-secret" + SOURCE + " --repo example/site --secret EXAMPLE",
          "cf sync-github-secret" + SOURCE + " --repo invalid --secret EXAMPLE --json",
          "sync status --json", "receipts --summary --json")


def store_records(mcp, env, vault, values, private):
    actions = [call(1, "vault_import", {"vaultName": vault, "entriesJson": json.dumps(values)})]
    result = exchange(mcp, Path(env["HOME"]), env, actions, private)
    if result[0]["result"].get("isError"):
        raise AssertionError("failed to create temporary provider fixtures")


def compare_commands(rust, blood, factory, actions, title, *, color=False):
    results = []
    for exe in (rust, blood):
        test_binary(exe)
        remote = factory()
        with tempfile.TemporaryDirectory(prefix="vaultly-cli-provider-") as d, provider(remote) as url:
            home = Path(d)
            env = color_mode(fresh_store(home, approvals=getattr(remote, "approvals", ()), agent="cli-agent"), color)
            env["VAULTLY_TEST_PROVIDER"] = url
            if factory is ReadCloud:
                vault = "cf-example"
                fields = {"CLOUDFLARE_API_TOKEN": remote.token, "CLOUDFLARE_ACCOUNT_ID": "acct"}
            else:
                vault, fields = "app", {**remote.tokens, "SOURCE": remote.value}
            store_records(rust.with_name("vaultly-mcp"), env, vault, fields, remote.private)
            entries = [invoke(exe, env, args, remote.private) for args in actions]
            verify_audit(env)
            for path in (home / "store").rglob("*"):
                if path.is_file():
                    assert_private(path.read_bytes(), (*remote.private, env["VAULTLY_MASTER_PASSWORD"]))
            assert remote.calls and all(item[2] for item in remote.calls)
            results.append((normalize(entries, d), remote.calls))
    compare(results[0][1], results[1][1], title + " HTTP")
    compare(results[0][0], results[1][0], title + " CLI")
    failures = {index for index, row in enumerate(results[1][0]) if row["exit"]}
    if factory is ReadCloud:
        assert failures == {18, *range(22, len(actions))}, failures
    else:
        assert failures == set(range(4, 10)), failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("blood", type=Path)
    args = parser.parse_args()
    rust, blood = args.rust.resolve(strict=True), args.blood.resolve(strict=True)
    for color in (False, True):
        suffix = " with color" if color else ""
        compare_commands(rust, blood, ReadCloud, READS, "Cloudflare" + suffix, color=color)
        compare_commands(rust, blood, Writes, COPIES, "sync" + suffix, color=color)


if __name__ == "__main__":
    main()
