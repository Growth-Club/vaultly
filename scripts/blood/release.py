"""Check the exact commit for CLI, Pages and Worker builds without importing prior artifacts."""
import json
import re
import subprocess
import sys


def verified(response, repository, commit):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Expected an exact Git commit")
    # Query the workflow endpoint by push, main and exact SHA with per_page=1.
    # Treat a missing run or an unfinished evaluation as unverified.
    runs = response["workflow_runs"]
    count = response["total_count"]
    if (not isinstance(runs, list) or type(count) is not int or count < 0
            or len(runs) != min(count, 1)):
        raise ValueError("Unexpected parity workflow response")
    if not runs:
        return False
    run, = runs
    if (run["event"] != "push" or run["head_branch"] != "main" or run["head_sha"] != commit
            or run["path"] != ".github/workflows/blood-parity.yml"
            or run["repository"]["full_name"] != repository
            or run["head_repository"]["full_name"] != repository):
        raise ValueError("Parity evidence does not belong to the requested repository and commit")
    return (run["status"], run["conclusion"]) == ("completed", "success")


def lookup(repository, commit):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Expected an exact Git commit")
    response = subprocess.check_output([
        "gh", "api", "--method", "GET", f"repos/{repository}/actions/workflows/blood-parity.yml/runs",
        "-f", "branch=main", "-f", "event=push", "-f", f"head_sha={commit}", "-F", "per_page=1",
    ], timeout=60)
    return verified(json.loads(response), repository, commit)


if __name__ == "__main__":
    repo, sha = sys.argv[1:]
    print("true" if lookup(repo, sha) else "false")
