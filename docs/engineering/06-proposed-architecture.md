# 06. Decisions and proposed architecture

Each record says what was decided, what else was considered, and what would change
the decision. **Built** means it is in this source tree. **Proposed** means nobody
should rely on it yet. State: 25 December 2026.

| Record | Decision | State |
|---|---|---|
| [ADR 1](#adr-1-isolation) | Same user stays the default and is named as such; a broker for separate OS users is opt-in | Broker built, experimental; it deploys Pages and Netlify |
| [ADR 2](#adr-2-an-approval-covers-an-operation) | An approval covers one described operation | Built |
| [ADR 3](#adr-3-operations-not-a-proxy) | Named operations, no general request proxy | Built; revisit with user evidence |
| [ADR 4](#adr-4-one-registry-for-agent-tools) | One registry describes every agent tool | Built |
| [ADR 5](#adr-5-approving-from-another-device) | A paired phone signs with a passkey, on a page that the owner's computer serves | Built |
| [ADR 6](#adr-6-the-platform-stays-optional-and-blind) | The Platform stores names and events, never values | Built |
| [ADR 7](#adr-7-no-sdk-for-now) | The CLI's JSON and MCP are the interface for programs | Built |

## ADR 1: Isolation

**Problem.** The MCP server runs as the owner's OS user, and so does the agent. An
agent that can run programs can therefore read the encrypted store, on Linux also the
stored master password while the keyring is unlocked. No check inside Vaultly
changes that. The operating system has to separate the two.

**Options.**

| | What it stops | What it costs | Deployments |
|---|---|---|---|
| A. Same user (today) | An agent that uses only Vaultly's interfaces | Nothing | Yes |
| B. The store belongs to another OS user; a broker serves the agent through a socket | Reading the store, the password and Vaultly's memory | One more OS user and a service. Owner commands run as that user | Pages and Netlify: the agent's user builds and sends the finished files. No Workers: repository code must not run as the store's user |
| C. B, plus a third user that runs repository code | The same, for deployments too | Two more OS users; uploads must not need repository code | As B, and the build is what the registered command made. Workers: only if Vaultly uploads a finished bundle itself |
| D. The agent runs in a container or sandbox, the MCP server outside | The same as B, if home directory, keyring, session bus and Docker socket stay outside | The user's own setup | Yes |
| E. The operating system asks the person (Touch ID, polkit) before a stored key is used | Silent use of the stored password | On macOS a signed binary, so an Apple developer account | Yes |

**Decision.** A stays the default, because it needs no setup and most people run
agents that way. Vaultly must say so: `vaultly doctor` names the active mode, and the
threat model starts with it. B is built for Linux as an experiment (`vaultly broker`).
D is documented. Nothing creates OS users, installs services or asks for root.

**Deployments in B.** The build of a Pages project or a static Netlify site needs no
credential, so it can run as the agent's user. No third user is needed for that.
`vaultly broker connect` builds and sends file contents; the broker keeps a private
copy, checks and uploads it. No link, open file or path to follow crosses the socket.
Considered and rejected:

- *The broker reads the output directory.* The agent can put a link there, or change a
  file between the check and the upload.
- *The agent passes open files.* It can still write to them after the check, so the
  broker would copy them anyway.

The price: what the files were built from is the agent's statement. A third user (C)
would remove that, and is still proposed.

**What the prototype shows.** `apps/cli/scripts/isolation-check.sh` runs it with three
real users in a container without network: the agent's user can use the tools through
the broker, cannot read the store, the password or the broker's memory, and cannot
claim another agent's name, because the kernel reports who is connected. A third user
is refused. With a simulated provider it also deploys a site: the build runs as the
agent's user and cannot open the store, and the store's user cannot open the repository.

**Compared with others.** 1Password protects its store with a signed app and a
biometric prompt (E). KeyValet describes a separate service user with a root daemon on
macOS and TPM support on Linux (B and E). BlindVault has a local broker. All
three hand a credential to a request; none has to run a repository's deploy script,
which is why Workers would need C here.

**Before B can be called supported.**

1. A systemd unit that gets the password through `LoadCredential`, and a launchd job
   on macOS, both tested on real installations. The password is typed or passed in the
   environment today.
2. The macOS side tested with two users. The code compiles there; nothing else is
   known.
3. Owner commands that reach the store without `sudo -u`, and a time limit for the
   broker's unlocked session.
4. A deployment through the broker to a real account. Only a simulated one was used.

**What would change this.** A supported way to sandbox agents that most clients share
would make D the better default.

## ADR 2: An approval covers an operation

**Decision.** The owner approves a description that the engine built, and the engine
builds it again before the operation changes anything. Details in
[05](05-trust-and-authorization-model.md#approvals).

**Considered.** A time window for everything, like `sudo`: simple, and it lets an agent
do anything until it ends. A password prompt in the middle of an agent's call: it
blocks the client, trains people to type the password on demand, and tells them
nothing. A question through the MCP client: the client is the controlled program.

**Consequence.** The agent has to file a request and come back. The owner's inbox is a
command and a screen of the terminal interface, not a pop-up.

## ADR 3: Operations, not a proxy

**Problem.** Infisical Agent Vault, Varlock and KeyValet accept any HTTP request and add
the credential. That works with every API on the first day. Vaultly needs code for each
provider.

**Decision.** Stay with operations. A proxy decides about host, method and path; it
cannot say "this publishes 3 migrations and commit X to production", cannot check
afterwards whether that worked, and has to break into TLS connections with its own
certificate. Those are the things Vaultly is for.

**Consequence.** Vaultly is useless for an API it does not know. That has to be said on
the website, and it decides the order of new providers
([09](09-provider-integrations.md)).

**What would change this.** Several users who ask for the same "just call this API"
case. The first step then would be named requests that the owner writes down (method,
fixed host and path, typed parameters), not a proxy.

## ADR 4: One registry for agent tools

**Decision.** `capability.rs` describes every tool: permission, effect, credential
handling, audit events, errors, input and output. `tools/list`, `vaultly capabilities`,
the documentation tables and the contract tests come from it. A tool that is missing
there does not exist; a document that disagrees fails the tests.

**Consequence.** Changing a tool means changing its contract first. Before, four lists were
kept by hand, and the website's was missing 9 of the tools that existed.

## ADR 5: Approving from another device

**Problem.** An agent works for an hour while its owner is elsewhere, and stops at the
first operation that needs an approval.

**Decision.** `vaultly phone pair` shows a one-time link at the owner's terminal. The
phone's browser makes a passkey, and its public key goes into `phones.json`, sealed like
the policy. `vaultly phone serve` serves the page. To approve, the phone signs a digest of
the whole approval: request, agent, scope, mode and expiry. The engine checks the
signature against the sealed list when an agent uses the approval, not only when it
arrives, so nothing between phone and engine has to be trusted with the decision.

**Why a page on the owner's computer, not a relay.** The first sketch published requests
to a relay such as the Platform. Then somebody has to run one, and names leave the
computer. Many people already reach their computer through a private network such as
Tailscale, which also gives it the HTTPS address that passkeys need. A relay can be added
later without changing what is signed.

**Why a passkey, not an app.** Browsers on current phones have them, the private key stays
in the phone's secure hardware or the passkey account, and each use needs a fingerprint, a
face or a code. Vaultly checks for that flag and refuses a signature without it.

**Limits it sets.** 60 minutes for each approval, five phones, nothing shown before a
paired phone has unlocked the page. Removing a phone ends its approvals, also when an
older `phones.json` is put back, because the log has the removal.

**What it does not solve.** The phone shows what the page shows. A program that runs as
the owner can serve its own page on that port; ADR 1 is the answer to that program. The
page sends no notifications: they would need a push service, and so a third party that
learns when an agent asks.

## ADR 6: The Platform stays optional and blind

**Decision.** Everything works without the Platform. It stores users, roles, vault names
and event labels, and has no field for a credential value.

**How events get there.** `vaultly platform send` sends the receipts since the last time,
and `--preview` prints the requests without sending them. It is an owner command; nothing
runs in the background, and agents have no tool for it. `vaultly platform activity` lists
the newest events.

- **What is sent** is an id, a time and one line of text. The engine builds the line from a
  fixed list: caller, operation, target, vault, state, error code
  (`engine/activity.rs`). A structured event would need new columns and a new version of
  both servers for each new field.
- **No credential names.** Marking an operation on a trap would give the trap away, and so
  would leaving it out. Events that never name a credential do neither.
- **A stored value in a name stops the whole send.** Skipping that event would hide it.
- **Once each.** `platform.json` remembers the last confirmed operation, and the servers
  record an operation id once, so a lost answer does no harm. The place in the log
  counts, not the time: a long operation that ends late is not missed.
- **A new endpoint**, `POST /v1/admin/receipts`, because an older Platform would ignore an
  id sent to `/v1/admin/record` and record events twice. It refuses every field it does
  not know. The D1 schema is unchanged.

**Open.** Reading needs the admin token, as before. A view for viewers would show them
vault and target names, and is the owner's decision. Events do not say which person or
computer sent them. There is no filter for private vaults on the same computer.

## ADR 7: No SDK for now

**Decision.** No TypeScript, Python or Rust library. Programs use `--json` and the exit
codes, agents use MCP. `vaultly-core` is an internal crate without a stable interface.

**Reason.** An SDK would have three languages to maintain and one likely use: reading a
value into a program, which is what Vaultly refuses to agents. SecretSpec and the cloud
providers' own libraries do that well.

**What would change this.** A framework that needs to offer Vaultly's operations as native
functions and cannot use MCP.

## Where this leads

```mermaid
flowchart LR
    subgraph agentuser["OS user: agent"]
        agent["Agent"]
    end
    subgraph builduser["OS user: builder (proposed)"]
        build["Repository build,<br/>no credentials"]
    end
    subgraph storeuser["OS user: vaultly"]
        broker["Broker (experimental)"]
        engine["Engine"]
        store[("Store")]
    end
    owner["Owner's terminal"]
    device["Paired device (proposed)"]
    cf["Provider"]

    agent -- "operation, own finished build" --> broker --> engine --> store
    engine -- "source" --> build -- "output, scanned" --> engine
    engine -- "credential, finished build" --> cf
    owner -- "typed password" --> engine
    device -. "signed decision through a relay" .-> engine
```

Nothing in this picture is needed for today's default mode, and today's stores,
policies and clients keep working in it.
