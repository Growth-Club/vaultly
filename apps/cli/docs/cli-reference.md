# Vaultly CLI reference

Vaultly keeps credentials encrypted on this machine and uses them for you and
for AI agents. Without `VAULTLY_HUMAN_MODE=1` every command runs as an agent
would run it: no prompts, and no stored value in any answer.

This page describes the source tree. [CHANGELOG.md](../CHANGELOG.md) lists what
is newer than the latest release.

## Interactive terminal

Run `vaultly` on macOS or Linux to open a session. Type `/` to search commands,
or type one, such as `/target list --json`. ↑/↓ choose a suggestion, Tab
inserts it, Enter runs it, `/help <command>` explains it and `/quit` leaves.
Ctrl-W erases a word, Ctrl-U to the start of the line, Ctrl-K to its end. The
output stays in the terminal's scrollback. While `/mcp` runs, Ctrl-D on an empty
line ends it. With redirected input or output, `vaultly` prints its help.

`/vaults` opens a full-screen browser. It shows names, dates and states, never
a stored value.

| Key | View |
|---|---|
| `v` | Vaults. Enter shows a vault's credential names and expiry dates |
| `a` | Approval requests. Enter reads one, `y` approves, `n` denies, `x` takes an approval back |
| `l` | Activity: what agents and you did, newest first. Enter shows the receipt |
| `h` | Credentials that expire soon or have expired |
| `t` | Deployment targets. Enter runs the read-only preflight |
| `p` | The connected Platform |

`j`/`k` or the arrows move, `f` filters, `r` refreshes, `u` unlocks with the
typed master password, `/` returns to the commands and Esc goes back. A new
request rings the terminal's bell and shows up in every view. The browser only
looks; an action runs the ordinary command, with the same proof as below.

## Practice an approval review

Run `vaultly demo --practice` in a terminal or enter `/demo --practice` in
the command palette. The Blood candidate walks you through four decisions
about a fictional copy request. Compare the planned destination with the
actual request, choose a duration, decide what to do after a lost reply
and end access.

Type `1` or `2` and press Enter. A wrong choice gives you an explanation
and another chance. Type `q` or press Enter on a blank line to stop.
Practice needs a terminal for input, output and errors. It saves no answers
and can run before you create a store. Use `vaultly demo --step` for the
separate narrated simulation.

## Set up

```bash
VAULTLY_HUMAN_MODE=1 vaultly init                        # choose the master password
VAULTLY_HUMAN_MODE=1 vaultly add my-app API_TOKEN        # the value comes from a hidden prompt
vaultly mcp install --client claude-code                 # connect an agent (see clients.md)
```

`init` offers to store the master password in the operating system's
credential store, so that agents can unlock without it. You can do that later
with `VAULTLY_HUMAN_MODE=1 vaultly keychain store`. `vaultly status` shows what
is set up, and `vaultly demo` plays the whole workflow on a made-up project
without touching anything of yours.

## Who runs a command

Without `VAULTLY_HUMAN_MODE=1` a command runs as the agent identity
`cli-agent`: it never prompts, and it sees and does only what the policy
allows.

`VAULTLY_HUMAN_MODE=1` asks for owner mode. It also needs a terminal and proof
that you are the owner:

| Command | Proof |
|---|---|
| Reading a value, changing permissions or credentials, most owner commands | The master password, typed at the terminal |
| Taking access away: `kill`, `approvals deny`, `approvals revoke`, `keychain remove`, `human revoke` | At most a `y`, so that it works in a hurry |
| Looking at requests, receipts and `status` | Nothing: they show names and never a value |

To skip typing the password for a while, run
`VAULTLY_HUMAN_MODE=1 vaultly human approve`. It asks for the password once and
lasts 15 minutes (`--minutes`, at most 1440). `get`, `env`, plaintext `export`,
`run`, `backup`, `delete <vault>`, `cf remove`, `restore`, and everything that
changes what agents may do ask for the typed password even then.
`VAULTLY_MASTER_PASSWORD` and the stored copy never count as proof.

## Agents and their permissions

MCP tools run as `mcp-agent`, or as the name in `vaultly mcp --agent <name>`.
The agent-mode CLI runs as `cli-agent`. In a new store an agent may list vaults
and credential names, store and replace credentials, and read Cloudflare
resources. Deleting needs a grant (`vaultly policy grant '*' --op delete`). A
store made by 1.3.0 or older [keeps](config.md#agent-policy-grants) the earlier
default, which includes it. An agent can never read a value.

```bash
export VAULTLY_HUMAN_MODE=1                              # in your own terminal only

vaultly agent add claude-code --profile deployer --vault acme-staging
vaultly policy grant claude-code --op deploy --target acme-web-staging --for 8h
vaultly policy grant claude-code --op cf_write --vault acme-staging --dry-run
vaultly policy deny '*' --op delete_vault                # wins over every grant and approval
vaultly policy revoke claude-code --op deploy
vaultly agent block claude-code                          # stops it at once; `unblock` undoes it, and ends a pause
```

| Profile | Permissions |
|---|---|
| `read-only` | See names, expiry dates and cloud resources |
| `developer` | The same, and store, replace, rotate and delete credentials |
| `deployer` | Read-only, plus deploy registered targets |
| `ci` | Deployer, plus the approved maintenance scripts |

To see what a policy means:

```bash
vaultly agent list                                       # every identity
vaultly agent inspect claude-code                        # its permissions, vault by vault
vaultly policy explain deploy_target --agent claude-code --target acme-web
vaultly policy validate                                  # errors, and rules that may surprise you
```

`policy grant` changes nothing with `--dry-run`. `--vault` limits a grant to one
vault, `--target` to one deployment target, and `--for` ends it. Outbound sync
also needs an exact rule (`--sync-key`, `--sync-dest`, and `--sync-name`,
`--sync-env` or `--sync-team`). The policy file and its seal are described in
[config.md](config.md#agent-policy-grants).

`vaultly capabilities` lists the tools agents get and the fingerprint of that
list. `vaultly capabilities --verify <FILE>` names what differs from a list you
saved; see [Check the tool list](mcp-tools.md#check-the-tool-list).
In the Blood candidate, `vaultly capabilities --schemas` exports the full
input and output definitions without starting a server or opening a store.

### Approvals

An agent without a grant can ask for one operation. Over MCP it calls
`approval_request`; in the CLI:

```bash
vaultly approvals request --reason "release 2.4" deploy acme-web
```

You decide at a terminal:

```bash
VAULTLY_HUMAN_MODE=1 vaultly approvals                   # what is waiting
VAULTLY_HUMAN_MODE=1 vaultly approvals show <ID>         # exactly what it would do
VAULTLY_HUMAN_MODE=1 vaultly approvals approve <ID>      # once, within 60 minutes
VAULTLY_HUMAN_MODE=1 vaultly approvals approve <ID> --for 2h
VAULTLY_HUMAN_MODE=1 vaultly approvals deny <ID> --reason "after the freeze"
VAULTLY_HUMAN_MODE=1 vaultly approvals revoke <ID>       # or --all
```

An approval covers only the operation it shows. If the target, account,
project, branch, directory, build command, Git revision or script is different
when the agent acts, the approval does not apply. A request waits for 24 hours.
In the interactive terminal, press `a` in `/vaults` to see new requests as they
arrive.

### Approving on a phone

You can also decide on a phone, with a fingerprint, a face or the phone's code.
Your computer serves a small web page for it; there is no app and no server of
ours in between.

1. **Give the page an HTTPS address.** Phones refuse passkeys without one, and
   Vaultly itself answers only on this computer, port 8787. With
   [Tailscale](https://tailscale.com/kb/1242/tailscale-serve) on both devices:

   ```bash
   tailscale serve --bg 8787
   ```

   Any other reverse proxy with a certificate works too. Keep it inside your own
   network.
2. **Pair the phone.** This needs the master password and shows a code to scan,
   with a link that works once, within 10 minutes:

   ```bash
   VAULTLY_HUMAN_MODE=1 vaultly phone pair --url https://computer.example.ts.net
   ```

3. **Serve the page** for as long as you want to be asked. Over SSH, run it in
   `tmux` so that it outlives the connection:

   ```bash
   VAULTLY_HUMAN_MODE=1 vaultly phone serve
   ```

The page shows nothing before a paired phone unlocks it. It then lists the open
requests with the same details as `approvals show`, and you approve, deny or
take back. The request deadline tells you when you must decide. An approval
starts when you approve it. The default permits one use within 60 minutes.
You can also allow repeated use for 15 or 60 minutes. For deployments and
scripts, repeated use covers later revisions of the same target. The card
shows how the selected duration affects the revision check. The page checks
for new requests every five seconds while open.

```bash
VAULTLY_HUMAN_MODE=1 vaultly phone list
VAULTLY_HUMAN_MODE=1 vaultly phone remove <ID>
```

**A lost phone:** remove it. The approvals it gave end at once. Up to five phones
can be paired. A new master password forgets all of them, so pair them again.

**What to know.** The phone signs the operation, but it shows what the page
shows. A program that runs as your OS user could answer on that port in place of
Vaultly and show you something else. `phone serve` refuses to start when the
port is taken: find out by whom before you open the page.

## Projects and environments

`vaultly.json` in the root of a repository says which vault belongs to which
environment and which credentials it needs. It holds names only, so commit it:

```json
{
  "project": "acme",
  "required": ["DATABASE_URL"],
  "environments": {
    "staging": { "vault": "acme-staging", "targets": ["acme-web-staging"] },
    "production": {
      "vault": "acme-production",
      "required": ["STRIPE_SECRET_KEY"],
      "targets": ["acme-web", "acme-api"]
    }
  }
}
```

```bash
vaultly project init --env staging=acme-staging --env production=acme-production
vaultly project check                                    # what is missing or expired, by environment
vaultly project check production --json                  # exit code 1 when something is missing
vaultly project diff staging production                  # credential names only one of them has
```

`project init` takes the required names from `.env.example`, `.env.sample` or
`.env.template`, never the values. The file grants nothing. There is no default
environment, so no command picks production for you. Agents get the same check
from `project_check`, and a preflight reports missing credentials of the
target's environment.

## Health, copies and receipts

```bash
vaultly health                                           # expired and expiring, and what uses each one
vaultly sync status                                      # copies that are older than the vault
vaultly receipts --since 7d --state failed
vaultly receipts --since 7d --operation deploy --retry check_first
vaultly receipts --since 7d --summary --json
vaultly receipts --agent mcp-agent --operation deploy --from 2026-12-01T00:00:00Z --before 2026-12-02T00:00:00Z --limit 20 --json
vaultly receipts show <OPERATION_ID>
vaultly audit --verify
```

`health` shows a credential as expiring soon when it has 14 days or less
remaining. At the exact expiry time, Vaultly marks it expired. To replace
it, get a new value from the provider, store it, sync the copies again and
revoke the old value at the provider.

```bash
VAULTLY_HUMAN_MODE=1 vaultly scan                        # or: scan <DIRECTORY> --json
```

`scan` finds stored values that lie in plain text in a project, also replaced
and deleted ones: in an old `.env`, a note, or the address of a Git remote. It
names the file, the line and the credential, never the value, and exits with 1
when it finds one. It leaves out `node_modules` and `target`, values shorter
than 8 characters, and the Git history; for the history, and for credentials
that Vaultly does not hold, use a scanner such as gitleaks. Only the owner can
run it, because the answer would tell an agent whether its guess is right.

A receipt says what a deploy, script, copy, Worker secret change, encrypted
export or vault deletion did, what allowed it, what the provider confirmed and
whether it is safe to run again. Its states are in
[mcp-tools.md](mcp-tools.md#results). Receipts are part of the audit log on
this machine and reach as far back as that log. They stay here unless you send
them to a [Platform](#team-activity).

**Review an incident** (unreleased). `--from` includes the first instant and
`--before` excludes the last. Both take RFC 3339 timestamps with a time zone.
The time is the first recorded event for the operation. Use `--since 7d` for
a rolling window or `--from` for a fixed start. Exact filters for the agent,
operation, vault, target, state and retry advice combine with the time range.

Use `--retry check_first` to find operations that need a provider check.
`--retry safe` selects only explicit recommendations to retry safely.
`--retry no_advice` finds operations without a recommendation, including
refusals and incomplete records. All three filters work with `--summary`.
Filtering never reruns an operation or grants permission to do so.

The newest 20 matches appear by default. With `--json`, `totalMatches`
counts all matching operations visible to you in the retained audit log.
If `nextOffset` appears, pass its value to `--offset` with the same filters.
Keep a fixed end time while paging through a busy log. Each page reads the
current log, so rotation or a change in permissions can change the results.
If `chainIntact` is false, the results may be incomplete or altered.

**Prepare a report without names** (unreleased). Add `--summary` to count
outcomes across every visible match. Omit `--limit` and `--offset`. The
report contains no vault names, caller names, operation IDs or individual
receipt details. Use `--json` for the same counts in a script.

`byState` counts operations by outcome. The separate `retry` counts reflect
recorded advice. `safe` counts operations marked safe to repeat, `checkFirst`
counts operations that require checking the provider before repeating them,
and `noAdvice` includes successes, refusals and interrupted operations with
no recorded recommendation. Check any unknown outcome before retrying.

## Team activity

A team can run its own [Platform](../../platform/README.md) and collect there what
was done on each computer. Nothing is sent unless you run `send`.

```bash
VAULTLY_HUMAN_MODE=1 vaultly platform login --url https://platform.example.com
VAULTLY_HUMAN_MODE=1 vaultly platform send --preview   # exactly what would be sent
VAULTLY_HUMAN_MODE=1 vaultly platform send             # the receipts since the last time
VAULTLY_HUMAN_MODE=1 vaultly platform activity         # the newest events, from everyone
```

`send` and `activity` need the Platform's admin token. A viewer token is refused,
and nothing is recorded.

Each operation is sent as three fields:

```json
{"id":"op_d77eb56180d0bded","ts":1798196648,"label":"cli-agent: deploy site in cf-example: succeeded"}
```

| Leaves this computer | Stays here |
|---|---|
| The operation's id and when it ended | The names of credentials |
| Who: the agent's name, or `owner` | Destinations, projects, branches, commits and script names |
| The operation, the target's id and the vault's name | Addresses, the provider's ids and approvals |
| How it ended, and the error code | Calls refused before they started, operations without a receipt, and the rest of the audit log |

- **Vault and target names are sent for every vault**, also for private ones on
  the same computer. Look at the preview first.
- **Stored values.** Names are compared with every stored value, as command output
  is. When one contains a value, even a short one, nothing is sent, and you get
  the id of the operation. Sending goes on once the value is no longer stored
  (its history and the trash count too), or the log no longer holds that
  operation.
- **Traps.** Events never name a credential and look the same for a
  [trap](#traps). Warnings about traps are not sent.
- **Nothing twice.** `platform.json` holds the last operation the Platform has
  confirmed, and the Platform records each id once. When the connection breaks,
  run `send` again. `platform logout` forgets the place; after the next login
  everything still in the log is sent once more, and what the Platform knows is
  not repeated.
- **Who is who.** Every computer's owner is called `owner`. The Platform does not
  learn which person or computer sent an event.
- An older Platform refuses `send` with a message. Update it first.

## Traps

```bash
VAULTLY_HUMAN_MODE=1 vaultly trap add <VAULT> STRIPE_SECRET_KEY   # a made-up value that fits the name
VAULTLY_HUMAN_MODE=1 vaultly trap list                            # which agent used one, how and when
VAULTLY_HUMAN_MODE=1 vaultly trap remove <VAULT> STRIPE_SECRET_KEY
```

A trap is a made-up credential that nobody has a reason to use. An agent that
names it in a call that would use, copy, change or delete it follows somebody
else's instructions, or is looking around. You then see a warning with the
agent, the tool and the time in `vaultly status` and `vaultly health` (as the
owner), in the terminal interface, and in `trap list`. `vaultly audit` marks
the entries with `"trap": true` for you.

- **What counts:** storing, rotating, rolling back, deleting or restoring it,
  copying it to a service, asking for an approval to copy it, and `vaultly get`.
  Refused calls count too.
- **What does not count:** listing names, dates and earlier versions, and
  everything that works on a whole vault: export, import, deploy, scripts,
  health. Your own commands never count.
- **What the agent sees:** an ordinary credential. The call is refused or
  carried out like any other, because a special refusal would give the trap
  away. The value is worth nothing, and an earlier one stays in the history.
- **A good name** is one an agent has no task for, such as the live key of a
  service you do not use. Tell your team. A name that already exists is
  refused, and so are the names Vaultly uses itself, such as
  `CLOUDFLARE_API_TOKEN`.
- **The value** follows the name. `--format` chooses another look, and
  `--value-stdin` takes your own, for example a canary token.
- **Settle a warning** with `trap add` on the same name, which sets a new trap,
  or with `trap remove`. Deleting the trap does not end the warning, so an
  agent cannot do it.

**What a trap cannot notice.** Vaultly sees only calls that go through Vaultly.
A program that runs as your OS user, reads the value in another way and uses it
elsewhere is not noticed: the made-up value belongs to no service that could
report it. A canary token from a service that watches it closes a part of that
gap. When `vaultly scan` finds the value of a trap in a file, it says so.

Warnings come from the audit log and reach as far back as it does. They need
the master password: while the store is locked, `vaultly status` says that the
traps were not checked. If a real credential was imported under the name of a
trap, `trap list` shows that its value was replaced.

## Killswitch

`VAULTLY_HUMAN_MODE=1 vaultly kill` stops every Vaultly process, removes the
stored master password and revokes the owner approval. Nothing unlocks until
you re-open the vault:

```bash
VAULTLY_HUMAN_MODE=1 vaultly unlock                      # typed master password
VAULTLY_HUMAN_MODE=1 vaultly keychain store              # lets agents unlock again
```

Never run `vaultly init` to recover: on an existing store it deletes every
vault.

## Credentials in detail

| Command | Purpose |
|---|---|
| `vaultly add <VAULT> <KEY>` | Store or update a credential from a hidden prompt (`--ttl`/`--expires` optional). `-k/--key` still works; `-v` warns because argv values land in shell history and the process list. `--value-stdin` reads the value from the first stdin line; the password and every confirmation then use the controlling terminal, so it works from an owner's shell (`pass show x \| VAULTLY_HUMAN_MODE=1 vaultly add app KEY --value-stdin`) but not from a process without a terminal |
| `vaultly get <VAULT> <KEY>` | Read a credential (owner only) |
| `vaultly delete <VAULT> [KEY]` | Delete a credential (to the trash) or a whole vault (an encrypted copy is kept; `trash restore <VAULT>` brings it back) |
| `vaultly env <VAULT> [--keys A,B]` | Print shell `export` lines (owner only). Keys that are not shell identifiers or that name code-executing variables (`PATH`, `LD_*`, `NODE_OPTIONS`, `BASH_ENV`, ...) are skipped unless named with `--keys`. A name in `--keys` that the vault does not hold is an error |
| `vaultly run <VAULT> [--keys A,B] -- <CMD>` | Run a command with injected values (owner only; same name filtering as `env`; injected and skipped names go to stderr) |
| `vaultly import <FILE> [--vault NAME]` | Import personal credentials (.env, .json, .yaml, .csv; `--encrypted` for an export blob) |
| `vaultly export <VAULT> <FILE> [--encrypted] [--force]` | Plaintext export (owner only) or an encrypted portable blob; refuses an existing file unless `--force` |
| `vaultly generate [-l N] [-s]` (alias `gen`) | Print a fresh random value (16–4096 characters) in any mode; it is not stored. Agents should use `vault_generate`/`vault_rotate`, which never return the value |
| `vaultly rotate <VAULT> <KEY>` / `--expired` | Replace an existing credential without displaying it. Changes only Vaultly's copy, not the credential at its provider. Never creates a key unless `--create`; the old value goes to history; the credential keeps its lifetime unless `--ttl`/`--expires`/`--no-expiry` |
| `vaultly rotate <VAULT> <KEY> --at-provider neon:<PROJECT>/<BRANCH>/<ROLE>` `[--also KEY]` `[--json]` | Reset the password at Neon and store the new one. See [below](#rotation-at-neon) |
| `vaultly backup <FILE>` / `vaultly restore <FILE>` | Encrypted backup bundle (asks before it replaces an existing file) / restore it (restored vaults are re-sealed). A bundle made under another key (another store, or before `passwd`) is refused unless `--reencrypt`: Vaultly then asks for the backup's master password (or reads it with `--backup-password-stdin`), verifies both passwords, decrypts with the backup's key and re-seals under the live key. On a new machine, restore into an empty store with the backup's password; no `init` first. `--replace` also removes live vaults the backup does not contain, inside the same snapshot/rollback protocol, and needs the typed word `REPLACE` (prompt or `--confirm REPLACE`; `--yes` does not cover it). `--json` prints `{file, restored, removed, reencrypted}` |
| `vaultly backup --check <FILE>` | Open a backup with its password and count what it holds, without restoring it. See [recovery.md](recovery.md) |
| `vaultly trash list --vault <VAULT>` / `trash restore <VAULT> [KEY]` / `trash purge <VAULT>` | List, bring back or finally delete what `delete` removed. Without a key, `restore` brings back a whole deleted vault |
| `vaultly integrity [--json]` | Check the vault-set seal (rolled-back, reappearing or missing files); exits 1 on issues. `--accept --confirm ACCEPT` (owner only) re-seals the files as they are |

### Moving from another tool

Every tool below can write a `.env` file, and `vaultly import` reads it. Look first
with `--dry-run`, which prints the names it found and stores nothing:

```bash
umask 077                                            # the file is readable by you only
doppler secrets download --no-file --format env > move.env   # Doppler
infisical export > move.env                                  # Infisical
bws secret list --output env > move.env                      # Bitwarden Secrets Manager

export VAULTLY_HUMAN_MODE=1
vaultly import move.env --vault app-staging --dry-run
vaultly import move.env --vault app-staging --delete-after
```

`--delete-after` overwrites and removes the file, but only if every line was
understood. A name that already exists gets the new value and keeps the old one in its
history. Run the first command yourself, not through an agent: until the file is
gone, anything that runs as you can read it.

## Cloudflare commands

```text
vaultly cf add [NAME] [-t TOKEN] [-a ACCOUNT_ID]
vaultly cf list
vaultly cf remove <NAME>
vaultly cf zones <NAME>
vaultly cf pages <NAME>
vaultly cf pages-bindings <NAME> <PROJECT>  # names and resource ids, never values
vaultly cf d1 <NAME>
vaultly cf r2 <NAME>
vaultly cf kv <NAME>
vaultly cf secrets <NAME> <SCRIPT> [--list|--set <SECRET> --value-stdin|--delete <SECRET>]
vaultly cf versions <NAME> <SCRIPT>
vaultly cf dns list|upsert|delete ...       # upsert updates with PATCH; --no-proxied
vaultly cf sync-github-secret --from-vault <VAULT> --from-key <KEY> --repo <OWNER/NAME> --secret <NAME>
vaultly cf sync-vercel-env --from-vault <VAULT> --from-key <KEY> --project <PROJECT> --target production
```

Listings use the read-only `cf_api`, which agents have by default. Setting or
deleting a Worker secret and changing DNS need `cf_write`.

`sync-github-secret` copies one credential to a GitHub Actions secret of a
repository (`--env` for an environment secret). It uses your existing `gh`
login. `sync-vercel-env` copies one to a Vercel environment with the
`VERCEL_TOKEN` of the same vault; without `--target` it warns and uses
production. Neither shows the value or puts it on a command line. An agent
needs `github_sync` or `secret_sync` with a rule for that exact copy, or an
approval:

```bash
vaultly policy grant cli-agent --op github_sync --vault <VAULT> --sync-key <KEY> --sync-dest <OWNER/NAME>
```

Three more services share one command. The destination names the service, and
its token has to be in the same vault:

| `--to` | Writes | Token | `--env` |
|---|---|---|---|
| `gitlab:<group>/<project>` | A CI/CD variable on gitlab.com | `GITLAB_TOKEN` | Required: an environment, or `*` for all |
| `render:srv-<id>` | An environment variable of a service. Render uses it from the next deploy on | `RENDER_API_KEY` | Not used |
| `supabase:<project ref>` | An Edge Function secret | `SUPABASE_ACCESS_TOKEN` | Not used |

```bash
vaultly sync copy --from-vault <VAULT> --from-key <KEY> --to gitlab:<GROUP>/<PROJECT> --env production
vaultly policy grant cli-agent --op secret_sync --vault <VAULT> --sync-key <KEY> --sync-dest gitlab:<GROUP>/<PROJECT> --sync-env production
```

Vaultly creates a GitLab variable as protected, masked and hidden, so only jobs
on protected branches and tags get it. GitLab refuses to mask a value that is
shorter than 8 characters or has several lines; create such a variable there
first. An existing variable keeps its settings. These copies were tested against
a simulated service, not with a real account.

### Rotation at Neon

```bash
vaultly rotate <VAULT> DATABASE_URL --also DIRECT_URL --at-provider neon:<PROJECT>/<BRANCH>/<ROLE>
vaultly policy grant cli-agent --op provider_rotate --vault <VAULT> --target neon:<PROJECT>/<BRANCH>/<ROLE>
```

Neon makes a new password for the role, and Vaultly stores it without showing
it. `<PROJECT>` and `<BRANCH>` are ids, such as `quiet-forest-12345678` and
`br-cool-sun-87654321`. The vault needs a `NEON_API_KEY`; a
[project-scoped key](https://neon.com/docs/manage/api-keys) is enough and
reaches no other project.

Name every credential that holds the password, with `--also` for the second and
later ones. In an address such as `postgresql://user:password@host/db` only the
password changes. Any other value is taken for the password itself, so Vaultly
cannot check that it belongs to this role. Before anything changes, it checks
that each address does, and that the vault can be written.

The old password stops working and open connections are dropped. Vaultly then
lists the copies that are older than the vault. Copy those again, and restart
what reads the address.

The command exits with 0 when Neon has applied the password, with 3 when it was
still working on it after a minute, and with 1 otherwise. An error says whether
Neon changed the password:

- *Nothing was changed*: correct the cause and run it again.
- *The answer was lost*, or *the vault could not store the new one*: the vault
  has the old password, and it may no longer work. Run the same command again.
  It sets another new password and stores it; the lost one is not needed.

*Not confirmed* is no error, but also exits with 1: a password is stored, and
Vaultly could not make sure that it is the one that works. Test the connection.
The previous value is in the history.

An agent needs an approval, or a grant that names the role as above. This was
tested against a simulated Neon, not with a real account.

A vault that starts with `cf-` holds Cloudflare credentials. For a deployment
the account and project come from the registered target, never from an agent's
arguments.

## Target-bound deployment

Legacy explicit target registration (only for repositories that cannot be
discovered from Wrangler configuration):

```bash
VAULTLY_HUMAN_MODE=1 vaultly target add <ID> \
  --provider pages \
  --vault cf-example \
  --account-id <32-CHAR-ACCOUNT-ID> \
  --project <PAGES-PROJECT> \
  --project-dir <LOCAL-PROJECT-DIR> \
  --build-command 'npm run build' \
  --output-dir <BUILD-OUTPUT-DIR> \
  --branch main
```

Then an agent may run only the following. Preflight and deploy need the
`deploy` operation, and `exec` needs `run`, from a grant or an approval:

```bash
vaultly target list --json
vaultly preflight <ID> --json
vaultly deploy <ID> --json
# Maintenance scripts; one that changes something also needs its confirm word:
vaultly exec <ID> migrate:apply --confirm APPLY --json
```

`deploy` exits with 0 when the provider confirmed the result, with 3 when the
provider had not finished yet (`"status": "submitted"`) and with 1 when it
failed. After 3, look at the provider before you deploy again.

### Agent-safe dynamic adoption

An agent with the `deploy` operation can derive a target from a local Wrangler
config without receiving or choosing a Cloudflare account ID:

```bash
vaultly target adopt \
  --vault cf-example \
  --config apps/api/wrangler.jsonc \
  --json
# First-time provisioning (resource does not exist yet):
vaultly target adopt \
  --vault cf-example \
  --config apps/api/wrangler.jsonc \
  --create \
  --json
```

Vaultly resolves the account from the selected vault, reads the Worker or Pages
identity from the config, verifies the resource exists in that account, and
saves an idempotent target. The config must be the directory's single default
Wrangler config inside the current workspace. For agents the workspace (the
working directory) must be a repository root holding `.git` or
`package.json`; `/` and the home directory are refused. Worker adoption requires
`npm run deploy`, preserving repository predeploy guards. Adoption pins the
digests of `package.json`, `.npmrc` and the lockfile; when they change, agent
`deploy`/`exec` refuse to run npm with credentials until the owner re-adopts
with `VAULTLY_HUMAN_MODE=1` (agent re-adoption refreshes the config digest and
`--create` flag but keeps the old pins). Targets saved before pinning need one
human re-adoption. No raw credential is returned to the agent.

With `--create`, adoption registers a target whose resource does not exist
yet (audited as provisioning); the first deploy then creates it end to end:
Workers are created by the repository's own `npm run deploy`, and missing D1
databases / R2 buckets declared in the config's `d1_databases` / `r2_buckets`
bindings are provisioned in the vault-bound account first (new D1 ids are
patched back into the config). Only config-declared names in that account can
ever be created, and only for a target adopted with `--create`; a real
`database_id` is verified against the account and never replaced, and R2
`jurisdiction` is honored. `remote: true` R2 references are skipped.

The target record is validated and stored separately from secrets. The agent
cannot override its account ID, project, branch, paths, or build command.
Pages builds run without Cloudflare environment variables; Vaultly performs the
authenticated upload itself.

### Netlify sites

With `--config netlify.toml`, adoption registers the Netlify site the project is
linked to (`.netlify/state.json`), with the `NETLIFY_AUTH_TOKEN` of the vault. The
vault name is used as it is, without `cf-`. `preflight` and `deploy` work as they
do for Pages and need only the `deploy` operation; `exec` and `--create` are
refused. See [Deploy a static site to Netlify](netlify.md).

### Pages pre-publication scan and source maps

The same scan and the same source map setting apply to Netlify. Before a Pages upload, every asset, the Pages worker and the routing files are
scanned for any value stored in any vault (raw and encoded forms).
Pre-compressed assets (`.gz`, `.br`, and gzip detected by its magic bytes) are
decompressed up to 64 MiB and scanned as well. An asset that expands beyond
that limit (a decompression bomb) or does not decompress is a refusal, never a
skip. Agents get a fixed refusal message. The owner (human mode) also sees the
flagged asset paths, and after review can publish anyway:

```bash
VAULTLY_HUMAN_MODE=1 vaultly deploy <ID> --allow-secret-in-output   # asks to type PUBLISH; audited
```

Targets registered from this version on leave `*.map` source maps (also
`.map.gz`/`.map.br`) out of the upload. The owner opts in per target with
`--source-maps publish` on `target add` or a human-mode `target adopt`
(`--source-maps skip` reverts). Targets registered by earlier versions keep
publishing source maps (they are scanned like every asset) until the owner
chooses. Skipped maps are counted in the result (`skippedSourceMaps`) and the
audit log.

### Worker post-deploy verification

For an adopted Worker (one with a pinned Wrangler config), Vaultly checks the
result after `npm run deploy` exits successfully. It re-verifies the config
digest, then reads (GET only) the account's Worker list, the Worker's custom
domains, and the routes of each declared zone. The deploy fails, with a
`DEPLOY status=failed reason=post_deploy_mismatch` audit entry, when the
Worker named in the config was not updated by this deploy, or a declared route
or custom domain is missing or bound to another Worker. Checks the token cannot
read are recorded as unverified (`DEPLOY_VERIFY status=partial`) and do not
fail the deploy. Only top-level `route`/`routes` are checked, not `env.<name>`
routes.

### Pinned credential-receiving executables

`npm`, `npx` (deploy and `exec`) and `gh` (GitHub sync) receive credentials.
The owner pins the program each resolves to, plus its `#!` interpreter (for
example `node`), by canonical path and SHA-256:

```bash
VAULTLY_HUMAN_MODE=1 vaultly target pin            # npm, npx, gh (whichever resolve)
VAULTLY_HUMAN_MODE=1 vaultly target pin npm        # one command
vaultly target pin --show --json                   # status per program; changes nothing
```

A human-mode `target adopt` pins `npm` and `npx` as well. The pin file
(`executable-pins.json`) is sealed with a key derived from the vault key.
Agent deploys, `exec` runs and GitHub syncs are refused when a pinned program
or interpreter no longer matches its pin. An npm or node upgrade also changes
the hash; the error tells the owner to review the change and re-run
`VAULTLY_HUMAN_MODE=1 vaultly target pin`. Unpinned programs still run, with a
warning and an `EXEC_PIN status=unpinned` audit entry. A pin file edited
without the master key refuses every agent spawn until the owner re-pins. A
master-password change re-seals it. Owners are not checked.

### Preflight and maintenance execution

```bash
vaultly preflight <ID> --json
vaultly exec <ID> <script> [--confirm WORD] --json
```

`preflight` changes nothing, and needs `deploy` because it reads the same
account and repository. It answers "can this be deployed now": permission,
repository pins, required credentials, the Cloudflare token, the project or
Worker, required Worker secrets, and each D1 database with its pending
migrations and their safety verdicts. Run it before any deploy or migration.

| `readiness` | Meaning | Exit code |
|---|---|---|
| `ready` | A deploy would go ahead | 0 |
| `needs_attention` | It would go ahead, but read the marked checks first, such as pending migrations | 0 |
| `credential_expired`, `missing_configuration`, `blocked` | A deploy would be refused. `nextActions` says what to do and who can do it | 1 |
| `incomplete` | A check could not be made, so nothing is established. `errors` lists which | 1 |

`exec` reads `package.json` and runs npm in the registered target's
`project_dir`. The target must remain inside the workspace, which for agents
must be a repository root (`.git` or `package.json`). Scripts
defined only in a parent package are not used; expose the intended maintenance
entry point in the target package.

| Script | Confirm word | `D1_BACKUP_*` credentials |
|---|---|---|
| `check:migrations` | - | no |
| `backup:d1` | `BACKUP` | yes |
| `backup:verify` | - | yes |
| `migrate:apply` | `APPLY` | yes |
| `watchdog` | - | yes |
| `smoke` | - | no |
| `purge:test-accounts` | `PURGE` | no: run `backup:d1` first |
| `wrangler:pages-deploy` | `DEPLOY` | no |

Every script runs repository code with the target's Cloudflare credentials (one
authentication method and the account ID), so each one needs the `run`
operation. A script with a confirm word changes something: it is refused while
a pending migration is destructive without a guard, or when the migration state
cannot be read, and while a database has applied a migration whose file is
missing ([what to do](cloudflare.md#a-migration-is-applied-but-its-file-is-lost)).
`wrangler:pages-deploy` publishes, so it also needs `deploy`,
and Vaultly scans the build output for stored values first. The owner adds the
backup credentials once:

```bash
VAULTLY_HUMAN_MODE=1 vaultly add <cf-vault> D1_BACKUP_R2_BUCKET
VAULTLY_HUMAN_MODE=1 vaultly add <cf-vault> D1_BACKUP_PASSPHRASE
```

## Agent unlock

For local agents, run `VAULTLY_HUMAN_MODE=1 vaultly keychain store` once
(after `init`). On Linux that is an explicit opt-in after a
warning: while the keyring is unlocked, any process of your user can read the
stored master password, so use it only when agents run as a different user or
in a sandbox. For isolated CI, set `VAULTLY_MASTER_PASSWORD` in the process
environment. Vaultly never passes the master password to a child process and
never prompts in agent mode.

In agent mode the CLI ignores `VAULTLY_TRUSTED_PATH` and the proxy variables
(`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`). The Blood CLI and
MCP server connect directly to providers and the Platform in all modes.
See the [environment settings](config.md) for differences between builds.

## All commands

Generated from the program. `vaultly <command> --help` lists the options.

<!-- generated: commands -->

| Command | What it does |
|---|---|
| `vaultly tui` | Browse local vault metadata and connected Platform status in a terminal |
| `vaultly init` | Initialize Vaultly with a master password |
| `vaultly add` | Add or update a secret in a vault. Without --value the value is read from a hidden prompt (or stdin with --value-stdin) |
| `vaultly get` | Get a secret value (blocked in agent mode) |
| `vaultly list` | List all vaults, or keys in a specific vault |
| `vaultly delete` | Delete a secret key, or an entire vault if no key given |
| `vaultly env` | Output shell export statements for a vault (blocked in agent mode). Keys that are not shell identifiers, or that name code-executing variables (NODE_OPTIONS, BASH_ENV, LD_*, ...), are skipped unless named with --keys |
| `vaultly trash list` | List trashed (soft-deleted) secrets |
| `vaultly trash restore` | Restore a trashed secret, or a whole deleted vault |
| `vaultly trash purge` | Permanently delete all trashed secrets for a vault, including their history versions (they cannot be rolled back afterwards) |
| `vaultly platform login` | Store platform URL and token (connects this CLI to vaultly-platform) |
| `vaultly platform status` | Show connection status and platform health |
| `vaultly platform send` | Send the receipts since the last time to the platform. Nothing is sent unless you run this |
| `vaultly platform activity` | Show the newest events on the platform |
| `vaultly platform logout` | Remove stored platform credentials |
| `vaultly history` | Show version history for a credential (metadata only; no values) |
| `vaultly rollback` | Restore a previous version of a credential (human-only) |
| `vaultly diff` | Compare two vaults' credential key sets and metadata (read-only; no values) |
| `vaultly run` | Run a command with secrets from a vault injected as environment variables (human-only; agents must use approved deploy/exec flows) |
| `vaultly import` | Import secrets from a file (.env, .json, .yaml, .csv, or encrypted export) |
| `vaultly audit` | Read the hash-chained audit trail, optionally verifying its integrity |
| `vaultly backup` | Back up all vaults as an encrypted bundle (no plaintext) |
| `vaultly restore` | Restore an encrypted backup bundle |
| `vaultly integrity` | Check every vault, history and trash file against the store's authenticated record (detects a file swapped for an older copy) |
| `vaultly passwd` | Change the master password (re-encrypts every vault) |
| `vaultly policy list` | Show the effective agent policy (no secret values) |
| `vaultly policy grant` | Grant one operation to an agent, optionally scoped to one vault. Agent identities: `mcp-agent` (MCP tools), `cli-agent` (agent-mode CLI), `*` (default for any other agent) |
| `vaultly policy deny` | Forbid one operation, whatever else is granted or approved |
| `vaultly policy explain` | Say whether an operation or MCP tool is allowed, why, and what would change that |
| `vaultly policy validate` | Check the policy file: does it load, is it sealed, and does it say what you think it says |
| `vaultly policy revoke` | Revoke one operation from an agent (agent-wide and on every vault) |
| `vaultly policy seal` | Seal the current agent-policy.json with the vault key, so its grants take effect (an unsealed file can only narrow the default) |
| `vaultly approvals list` | List requests: open ones, or every one still on file with --all |
| `vaultly approvals show` | Show exactly what one request asks for |
| `vaultly approvals approve` | Approve a request: one use by default, or any number for a while |
| `vaultly approvals deny` | Deny a request |
| `vaultly approvals revoke` | Take back an approval that is still valid |
| `vaultly approvals cancel` | Withdraw your own request |
| `vaultly approvals request` | Ask the owner to approve one command (for agents without the grant) |
| `vaultly approvals` | See and decide what agents ask for (agents: `approvals request`) |
| `vaultly agent list` | List agent identities and what each may do |
| `vaultly agent inspect` | Show the effective permissions of one agent, vault by vault |
| `vaultly agent add` | Give a new agent identity a ready-made set of permissions |
| `vaultly agent block` | Stop an agent at once: every operation is refused until `unblock` |
| `vaultly agent unblock` | Give a blocked or paused agent its permissions back |
| `vaultly receipts show` | Show one receipt in full |
| `vaultly receipts` | Show deployments, scripts and copies with their verified outcome |
| `vaultly health` | Show expired and expiring credentials, and what uses each one |
| `vaultly broker serve` | Serve MCP on a socket. Run it as the user that owns the store |
| `vaultly broker connect` | Join an agent's MCP client (stdio) to a broker. Builds here what the agent deploys |
| `vaultly demo` | Watch agents and an owner work on a made-up project (nothing real is touched) |
| `vaultly project init` | Write a vaultly.json that names each environment's vault |
| `vaultly project check` | Say which required credentials are missing or expired; exits with 1 if any is |
| `vaultly project diff` | Compare the credential names of two environments |
| `vaultly scan` | Find stored values that lie in plain text in a project's files |
| `vaultly trap add` | Store a made-up credential that raises an alarm when an agent uses it |
| `vaultly trap list` | List the traps, and which agent used one, how and when |
| `vaultly trap remove` | Delete a trap and end its warning |
| `vaultly phone pair` | Pair a phone: shows a one-time link for it |
| `vaultly phone serve` | Serve the approval page until you stop it |
| `vaultly phone list` | List the paired phones |
| `vaultly phone remove` | Remove a phone; approvals it gave end at once |
| `vaultly sync copy` | Copy one credential to GitLab, Render or Supabase. The value is never shown |
| `vaultly sync status` | Show which copies are older than the credential in the vault |
| `vaultly capabilities` | List every MCP tool with the permission it needs |
| `vaultly expire` | List expired credentials and those expiring soon |
| `vaultly schedule print` | Print a ready-to-install cron or systemd schedule |
| `vaultly deploy` | Deploy a validated target (agent-safe; no arbitrary account/project args) |
| `vaultly exec` | Execute an approved maintenance script against a validated target (every script needs the human-granted `run` operation; script allowlist + typed confirmation for mutations) |
| `vaultly preflight` | Read-only preflight for a validated target (no mutations; agents need the owner-granted deploy operation) |
| `vaultly target add` | Register or replace a deployment target |
| `vaultly target adopt` | Discover and idempotently adopt the target described by a Wrangler config or netlify.toml. Account and project identity are resolved from the selected vault and live API |
| `vaultly target pin` | Pin credential-receiving executables (npm, npx, gh and their interpreter, e.g. node) by path and SHA-256. Owner only; agents are refused a credentialed spawn of a program that no longer matches |
| `vaultly target accept-migration` | Accept that a D1 database has applied a migration whose SQL file is lost. Owner only. Changes nothing in the database; pending migrations are checked as before |
| `vaultly target list` | List registered deployment targets (never includes secret values) |
| `vaultly target remove` | Remove a deployment target |
| `vaultly mcp install` | Print or write the MCP client configuration |
| `vaultly mcp` | Start MCP server for AI agents (or install its client config) |
| `vaultly cf add` | Add a Cloudflare account (API token OR global API key) |
| `vaultly cf list` | List all Cloudflare accounts |
| `vaultly cf remove` | Remove a Cloudflare account |
| `vaultly cf zones` | List zones (domains) for a CF account |
| `vaultly cf secrets` | Manage secrets for a deployed Worker (list, set, delete) |
| `vaultly cf pages` | List Cloudflare Pages projects |
| `vaultly cf pages-bindings` | List the bindings and variables of one Pages project (names and ids, never a value) |
| `vaultly cf d1` | List D1 databases in a CF account |
| `vaultly cf r2` | List R2 buckets in a CF account |
| `vaultly cf kv` | List Workers KV namespaces in a CF account |
| `vaultly cf versions` | List deployment versions of a Worker |
| `vaultly cf dns list` | List DNS records in a zone |
| `vaultly cf dns upsert` | Create or update a DNS record (looked up by type + name) |
| `vaultly cf dns delete` | Delete a DNS record by id |
| `vaultly cf sync-vercel-env` | Copy one vault credential into a Vercel project environment variable |
| `vaultly cf sync-github-secret` | Copy one vault credential into a GitHub Actions repository secret. The value travels vault -> `gh` only; it is never shown |
| `vaultly human approve` | Mint an expiring owner approval in the OS credential store (master password typed at the terminal) |
| `vaultly human revoke` | Revoke the owner approval immediately |
| `vaultly human status` | Show whether an owner approval exists |
| `vaultly keychain store` | Store master password in the OS credential store for auto-unlock |
| `vaultly keychain remove` | Remove master password from the OS credential store |
| `vaultly keychain status` | Check OS credential-store status |
| `vaultly kill` | Emergency killswitch: lock vault + clear the OS credential-store entry |
| `vaultly unlock` | Re-open the vault after `vaultly kill` (owner-only; the master password must be typed at the terminal) |
| `vaultly status` | Show vault status: vaults, OS credential store, platform |
| `vaultly version` | Print version and exit |
| `vaultly completions` | Generate or install shell completions for vaultly |
| `vaultly generate` | Generate a random secret |
| `vaultly rotate` | Rotate an existing secret in place (overwrite with a new random value), or rotate every expired secret with --expired. The secret keeps its lifetime unless --ttl/--expires/--no-expiry says otherwise (agent-safe: never prints values). With --at-provider, the provider resets the password and Vaultly stores the new one |
| `vaultly inspect` | Show metadata about a vault (never secret values) |
| `vaultly export` | Export all secrets from a vault to a file (blocked in agent mode) |
| `vaultly stats` | Show aggregated usage stats (vault/key counts, meta only) |
| `vaultly doctor` | Run environment diagnostics (init, permissions, keychain, config) |

<!-- end: commands -->
