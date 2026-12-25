# Security policy

Vaultly is a credential boundary, so we treat security reports as the highest
priority work.

## Reporting a vulnerability

Report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/Growth-Club/vaultly/security/advisories/new).
Do not open a public issue, pull request or discussion for a suspected
vulnerability, and never include real credentials in a report; use synthetic
values.

Please include the affected version (`vaultly version`), your platform, the
steps to reproduce, and the impact you expect.

## What to expect

- We aim to acknowledge every report within 72 hours.
- We confirm or rule out the issue, agree on a disclosure timeline with you,
  and keep you updated while a fix is prepared.
- Fixes ship as a new patch release with a GitHub security advisory. We credit
  reporters who want to be credited.

## Supported versions

Only the latest release receives security fixes. Upgrade before reporting if
you can.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Older releases | No |

## Scope

In scope:

- The `vaultly` CLI, its MCP server and the agent boundary described in
  [AGENTS.md](AGENTS.md) and the [threat model](apps/cli/docs/threat-model.md),
  for example any way for an agent to read a stored credential, the master
  password, or to run an arbitrary credential-injected process.
- Vault encryption, storage, audit-log integrity and OS credential-store
  handling.
- The self-hostable Platform service in `apps/platform`.
- The release pipeline and installers (`.github/workflows/release.yml`,
  `apps/cli/scripts/install-release.sh`, `apps/cli/install.sh`,
  `Formula/vaultly.rb`).

Out of scope: risks the threat model lists as residual, such as a compromised
host, or a process running as the owner's OS user that can drive the owner's
terminal or read the stored master password (the threat model's same-UID
trust model).

## Verifying a release

Each release archive has a `.sha256` file, which detects a corrupted download.
Releases from v1.2.4 on also carry a signed build-provenance attestation that
proves an archive (and `install-release.sh`) was built by this repository's
release workflow. With the [GitHub CLI](https://cli.github.com/) logged in:

```bash
gh attestation verify install-release.sh --repo Growth-Club/vaultly \
  --signer-workflow Growth-Club/vaultly/.github/workflows/release.yml
VAULTLY_REQUIRE_ATTESTATION=1 bash install-release.sh vX.Y.Z
```

`install-release.sh` verifies the archive's attestation automatically when
`gh` is available and logged in, and prints a warning when it is not.
`VAULTLY_REQUIRE_ATTESTATION=1` turns that warning into an error.

Releases after v1.3.0 also have the list of agent tools with their fingerprints,
attested the same way. With it you can check that your `vaultly` describes its
tools as the release does
([what that proves, and what not](apps/cli/docs/mcp-tools.md#check-the-tool-list)):

```bash
gh attestation verify vaultly-tools-vX.Y.Z.json --repo Growth-Club/vaultly \
  --signer-workflow Growth-Club/vaultly/.github/workflows/release.yml
vaultly capabilities --verify vaultly-tools-vX.Y.Z.json
```

They also have a bill of materials for each platform: the crates in the program
with version, licence and checksum, in the CycloneDX format that vulnerability
scanners read. It is made from the lock file, not from the finished program, and
attested the same way:

```bash
gh attestation verify vaultly-x86_64-unknown-linux-gnu-vX.Y.Z.cdx.json \
  --repo Growth-Club/vaultly \
  --signer-workflow Growth-Club/vaultly/.github/workflows/release.yml
```
