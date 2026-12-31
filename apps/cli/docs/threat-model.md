# Threat model

What Vaultly protects, against whom, and where that ends.

## The promise

An agent that talks to Vaultly over MCP or the agent-mode CLI can use
credentials through approved operations and **never receives a stored value from
Vaultly**. It cannot widen its own permissions through those interfaces, and
what it did is recorded.

The promise is about what passes through Vaultly. It is not a promise about
everything an agent can do on your machine.

## Who can do what

| Who | Trusted with | Not trusted with |
|---|---|---|
| **An agent, through MCP or the agent-mode CLI** | Names, dates, results, and the operations you allow | Values, its own permissions, a command or URL of its choice |
| **An agent that can run programs as your OS user** | Everything your user can reach. Treat it as yourself | - |
| **Repository code in a Worker deploy or an approved script** | The Cloudflare credentials of that target, while it runs | Other vaults, the master password |
| **Repository code in a Pages build** | Nothing: its environment is empty | - |
| **Another OS user** | Nothing | Your files and processes, by the operating system's own rules |
| **Someone with a copy of your vault files or a backup** | Unlimited attempts at your master password | - |

The second row matters most. Vaultly is not an isolation boundary between
programs of the same OS user. A program that runs as you and can drive your
terminal, or reach your desktop session, can read `~/.vaultly`, on Linux the
stored master password while your keyring is unlocked, and what you type. With
the master password it can open every vault, approve requests and seal its own
policy. The typed password for owner commands and the sealed policy stop an
agent that only uses Vaultly's interfaces. They do not stop a program that
already runs as you.

## Three ways to run an agent

`vaultly doctor` says which one is active (`isolation`).

| | Same user | Separate users with a broker | Agent in a container or sandbox |
|---|---|---|---|
| **Status** | Default, supported | Experimental, Linux | Your own setup |
| **How** | The client starts `vaultly mcp` | `vaultly broker serve` runs as the user that owns the store. The agent runs as another user and connects through a socket | The agent runs without your home directory, keyring and session bus. The MCP server runs outside |
| **Agent can read the vault files** | Yes, encrypted | No | No, if they are not mounted |
| **Agent can read the stored password** | On Linux, while the keyring is unlocked | No | No, without the session bus |
| **Agent's identity** | Selected in the client's configuration | The OS user, reported by the kernel | Selected in the configuration |
| **Limits** | See above | Deployments only of Pages projects and Netlify sites, [built by the agent](#a-deployment-through-the-broker). No Workers, scripts, imports or exports: they run repository code with credentials or touch files. You start the broker yourself, and it stops after 120 minutes, when its session ends. Not tested on macOS | Depends on the container. Mounting your home directory or the Docker socket undoes it |

`apps/cli/scripts/isolation-check.sh` checks the broker with three real users in a
throwaway container, and with a deployment to a simulated provider.

### A deployment through the broker

`vaultly broker connect` runs the target's build command as the agent's user, in
the agent's repository, and sends the contents of the finished files through the
socket. The broker opens no file of the repository and runs nothing from it.

- **Checked by the broker.** The target, the permission or approval, and the
  digest of the config. It writes the files to a private directory in its store,
  searches them for stored values and uploads that copy, so a change made after
  they were sent has no effect. It refuses paths that lead elsewhere, files over
  25 MiB, more than 2 GiB or about 20,000 files, and a build that needs more than
  half of the free disk space. Each agent can send one build at a time.
- **Only claimed by the agent's side.** Which commit was built, and that the
  registered command built it. For Netlify, also that `package.json` and the
  lockfile are unchanged. An agent can write to the socket itself and send other
  files. **So `deploy` through the broker allows an agent to publish any content
  on that site**, except stored values that the search finds. Approval and receipt
  say `builtBy: agent` and `claimedRevision`.
- **Left to you.** D1 migrations and new D1 databases, because both need the
  repository. When you adopt a target as the store's user, Vaultly reads the
  config and package files once as that user, so look at the repository first.
- **The agent's user trusts the broker** to name the registered build command,
  and runs it.

## Protections

### The vault

- Values are encrypted with AES-256-GCM. The key comes from the master password
  through PBKDF2-SHA256 with 600,000 iterations and a salt for each store.
- Each file is bound to its name, kind, label and write generation, so it cannot
  be swapped into another place or quietly replaced by an older copy. A seal
  over the whole set also detects files that were removed or put back
  (`integrity_violation`). Only the owner can accept such a state.
- Files are private to your user and written atomically. Every write goes
  through one lock, so a reader never sees half a password change.
- The master password is never written to a vault file, a log, a child process
  or an answer. `VAULTLY_MASTER_PASSWORD` is removed from the environment as the
  program starts.

### The agent's interface

- No tool returns a value. There is no tool for a command, a URL, a header or a
  request body of the agent's choice.
- Every answer passes a last check for stored values: current, earlier and
  deleted ones, in common encodings. When a vault cannot be read to compare
  with, the answer is withheld. Values that are short or look like ordinary
  words are not matched there, and text the agent sent in the same request is
  left alone, so that the check cannot confirm guesses.
- CLI output in agent mode and subprocess output are scrubbed against every
  stored value.
- Credentials named after variables that change how programs run (`PATH`,
  `NODE_OPTIONS`, `LD_*`, …) cannot be stored by an agent.
- The agent-mode CLI ignores proxy variables and `VAULTLY_TRUSTED_PATH`, so an
  agent cannot send a provider token through a proxy or program it chose.

### Permissions

- A new store allows names, credential writes and read-only Cloudflare calls. A
  store without a policy file also allows deletion to the trash. Whoever can
  remove the policy file as your OS user gets that wider default, not more.
  Everything with consequences needs a grant or an approval.
- The policy file is sealed with a key derived from the vault key. Without the
  seal it can only narrow the default; with a wrong seal nothing is allowed.
- An approval is a sealed record of one exact operation. The engine rebuilds the
  description from the real request and the target's current state and compares
  them. A one-time approval is marked as used in the audit log before the
  operation starts, so putting back an old approvals file does not revive it.
- A paired phone can give an approval too. It signs the same record with a
  passkey, after a fingerprint, a face or the phone's code, and the engine checks
  that signature each time the approval is used. The list of phones is sealed, so
  adding one takes the master password. The page's server holds no vault key.
- An owner command that reads a value or grants something takes the master
  password typed at the terminal. The stored copy and
  `VAULTLY_MASTER_PASSWORD` do not count.
- `kill` stops every Vaultly process and removes the stored password. It needs
  no password itself, only a terminal, because it takes access away. Only
  `unlock`, with the typed password, ends it.
- **An agent that is refused 20 times within 10 minutes is paused** for 30
  minutes, and the owner is told. This slows down an agent that searches for a
  gap; it does not stop one that asks slowly, or one that can write to the store
  as your user.

### Team activity

- Vaultly sends nothing to a Platform by itself. `vaultly platform send` is an owner
  command, and `--preview` shows the exact text. It holds names of agents, vaults
  and targets, the operation and how it ended. It never holds a credential's name,
  so a Platform's readers cannot tell which credential is a trap.
- The names are compared with every stored value first, and one match stops the
  whole send. The Platform refuses any field besides the id, the time and the line
  of text. It cannot judge whether that text is honest.
- The connection needs HTTPS, except to this computer. A program that runs as you
  can change `platform.json`, and with it the address and the point where sending
  goes on. The address is shown each time.

### Deployments

- A target fixes the provider, account, project, directory, build command and
  branch. An agent supplies its id. Adoption takes the account from the vault
  and the names from the Wrangler config, and checks that they exist. For a
  Netlify site it takes the team from the site, which must belong to the token.
- The target pins `package.json`, `.npmrc` and the lockfile. When one changes, or
  when `npm`, `npx` or `gh` is no longer the program the owner pinned, agents are
  refused until the owner has looked.
- A Pages or Netlify build is scanned for stored values, also inside compressed files,
  before anything is uploaded.
- After a deploy, Vaultly asks the provider what is live. What it could not
  confirm is reported as submitted or unverified, not as success.

### The record

- The audit log is a hash chain with a keyed head. Changed, removed or reordered
  entries show up in `vaultly audit --verify`. It holds names and outcomes.
- The intent is written before a change and the outcome after it. When it cannot
  be written, nothing runs.
- Every call in which an agent names one credential to use or change it is
  recorded, also a refused one. With a trap (`vaultly trap add`), a made-up
  credential nobody has a reason to use, such a call becomes a warning for the
  owner. No answer to an agent, and no plain file of the store, says that a
  credential is a trap.

## On Windows (experimental)

Vaultly builds from source on Windows, and CI runs its tests on one Windows
machine. There is no Windows release. Each protection that uses the operating
system has a counterpart, or the feature is refused:

| Protection | On Windows |
|---|---|
| Files only you can use | An access list with only your user, set when a file is created and checked afterwards. Administrators and the system can still take over a file, as root can elsewhere. A drive without access lists (FAT, some network drives) is refused |
| No links in the place of private files | Symbolic links and junctions are refused |
| One writer at a time | File locks of the system |
| Programs that receive credentials | Only an `.exe`, or a script with a `#!` line, that no other user can change, in a directory for which the same is true. `.cmd` and `.bat` files are never started: for `npm` and `npx`, Vaultly runs their JavaScript files with `node.exe`. npm itself still uses `cmd.exe` for the scripts of a package |
| Children end with Vaultly | Each runs in a job object, which ends it and everything it started, also when Vaultly is killed. They get no chance to clean up |
| A person at the terminal | A real console. A pipe does not count, also not one with the name of a Git Bash or Cygwin terminal. Use Windows Terminal, PowerShell or `cmd.exe` for owner commands |
| Memory of the process | Other programs of your user cannot open it to read. Administrators can |
| Stored master password | Windows Credential Manager, after the same opt-in as on Linux, because every program of your user can read it |

These do not work on Windows and say so: `vaultly broker`, so there is no way to
keep an agent of another Windows user apart, and `vaultly tui`. A project on a
network path (`\\server\share`) cannot be built or deployed, because `cmd.exe`
would run in another directory.

## What remains

1. **Worker deploys and approved scripts hand credentials to repository code.**
   The pins cover the package files, not the scripts they call and not
   `node_modules`. An approval names the checked-out commit, but the operation
   uses the files as they are, uncommitted changes included. Whoever can edit the
   workspace can read the target's token at deploy time. Allow `deploy` for
   Workers and `run` only in repositories you review, and give the token only the
   account and products it needs.
2. **The identity of an MCP client is selected, not proven,** unless it comes
   through the broker. A program that runs as you can start `vaultly mcp` under
   any name.
3. **A weak master password** can be found by guessing once someone has the
   files or a backup.
4. **Rolling back everything at once** goes unnoticed. If a program running as
   you replaces the whole store, `config.json` included, with an older complete
   copy, no counter outside the machine contradicts it. The same holds for a
   policy file together with its seal, and for audit entries written after the
   last keyed one.
5. **Program pins are checked just before the start.** A program that runs as
   you and swaps the file in that moment wins. Libraries that `npm` loads are
   not pinned.
6. **A credential you put into a prompt** is known to the agent before Vaultly
   sees it.
7. **A compromised machine** can read Vaultly's memory.
8. **Providers.** Vaultly cannot tell whether a credential was changed or
   revoked at the provider, or who else has it. Behaviour of Cloudflare, Vercel
   and GitHub is tested against a local simulation, not against live accounts.
9. **A trap notices calls, not values.** A program that runs as you, reads the
   made-up value and uses it outside Vaultly raises no alarm, because the value
   belongs to no service. With the master password it can also find out what is
   a trap. A name that an agent never tries tells you nothing.
10. **A phone shows what the page shows.** A program that runs as you can answer
    in place of `vaultly phone serve` and have you sign another operation than
    the one on the screen. A passkey is also as safe as the account that keeps it
    in step between devices.
11. **Releases before 1.2.4** trust a withdrawn TLS root
    (RUSTSEC-2026-0381, RUSTSEC-2026-0382). Upgrade.

## What to do

- Run agents you do not fully trust as another user or in a container.
- On Linux, store the master password for agents only when that is so.
- Start with the default permissions and add grants for one vault or target, for
  a limited time.
- Use one Cloudflare token for each account, with the fewest permissions that
  work.
- Set a trap or two in vaults that agents may use.
- Keep a backup outside this machine, and check it with
  `vaultly backup --check`.

## Verify it yourself

From the repository root with the [build tools](../blood/README.md) installed, run
the local checks. The [comparison suite](../../../docs/engineering/15-blood-port.md#cli-mcp-and-storage)
additionally exercises an installed archive against the pinned reference.

```bash
blood check --frozen
blood lint --frozen
blood test --frozen --release
```

The suites search answers, logs and files for the values they stored. They use
made-up credentials, temporary directories and a provider simulated on the
loopback interface. Ordinary parity checks keep the system keychain disabled.
The separate three-user [isolation check](../scripts/isolation-check.sh) is
for maintainers in a disposable Linux container. It performs owner operations.

Report a vulnerability privately, as described in
[SECURITY.md](../../../SECURITY.md).
