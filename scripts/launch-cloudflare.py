#!/usr/bin/env python3
"""Configure missing Actions secrets and deploy the Vaultly website and Platform."""
import argparse
import getpass
import json
import re
import subprocess
import sys
import warnings

PUBLIC = "Growth-Club/vaultly"
PRIVATE = "Growth-Club/vaultly-platform"
CLOUDFLARE_KEYS = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN")
VIEWER = "PLATFORM_TOKEN"
WORKFLOWS = {PUBLIC: "deploy-web.yml", PRIVATE: "deploy-worker.yml"}


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def secret_names(repo, *scope):
    rows = json.loads(output("gh", "secret", "list", "--repo", repo, *scope, "--json", "name"))
    return {row["name"] for row in rows}


def prompt(key):
    if not sys.stdin.isatty():
        raise ValueError(f"Run in your desktop terminal to supply {key}.")
    if key == VIEWER:
        print("Use a viewer token saved in your password manager for later CLI login.")
    value = getpass.getpass(f"{key} (hidden): ")
    if not re.fullmatch(r"[!-~]+", value):
        raise ValueError(f"{key} must contain printable characters without spaces.")
    if key == "CLOUDFLARE_ACCOUNT_ID" and not re.fullmatch(r"[a-fA-F0-9]{32}", value):
        raise ValueError("Expected a 32-character hexadecimal Cloudflare account ID.")
    return value


def configure(vault):
    public_names = secret_names(PUBLIC)
    private_names = secret_names(PRIVATE) | secret_names(PRIVATE, "--env", "production")
    destinations = [
        (PUBLIC, [], CLOUDFLARE_KEYS, public_names),
        (PRIVATE, ["--env", "production"], (*CLOUDFLARE_KEYS, VIEWER), private_names),
    ]
    missing = [(repo, scope, key) for repo, scope, keys, names in destinations
               for key in keys if key not in names]

    keys = dict.fromkeys(key for _, _, key in missing)
    vault_keys = set()
    if keys and vault:
        vault_keys = set(json.loads(output("vaultly", "list", vault, "--json"))["keys"])
        for key in CLOUDFLARE_KEYS:
            if key in keys and key not in vault_keys:
                raise ValueError(f"{key} is missing from the selected vault {vault}.")

    # Collect any owner input before changing remote configuration.
    supplied = {key: prompt(key) for key in keys if key not in vault_keys}
    for repo, scope, key in missing:
        if key in vault_keys:
            subprocess.run(["vaultly", "cf", "sync-github-secret", "--from-vault", vault,
                            "--from-key", key, "--repo", repo, "--secret", key, *scope], check=True)
        else:
            subprocess.run(["gh", "secret", "set", key, "--repo", repo, *scope],
                           input=supplied[key], text=True, check=True)
        print(f"Configured {repo} {key}", flush=True)


def deploy():
    runs = []
    failed = False
    for repo, workflow in WORKFLOWS.items():
        try:
            result = output("gh", "workflow", "run", workflow, "--repo", repo, "--ref", "main")
        except subprocess.CalledProcessError:
            failed = True
            continue
        match = re.search(rf"https://github\.com/{re.escape(repo)}/actions/runs/(\d+)\b", result)
        if not match:
            print(f"Dispatched {workflow}. Check https://github.com/{repo}/actions/workflows/{workflow} for its result.", file=sys.stderr)
            failed = True
            continue
        print(match.group(), flush=True)
        runs.append((repo, match[1]))
    for repo, run in runs:
        result = subprocess.run(["gh", "run", "watch", run, "--repo", repo, "--exit-status", "--interval", "10"])
        if result.returncode:
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", help="Existing local Vaultly vault for write-only secret sync")
    args = parser.parse_args()
    warnings.simplefilter("error", getpass.GetPassWarning)
    try:
        configure(args.vault)
        sys.exit(deploy())
    except (OSError, ValueError, EOFError, getpass.GetPassWarning, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
