# 11. Developer experience review

What it is like to use Vaultly, for the person and for the agent. The review compares the
released 1.2.4 with this source tree (23 December 2026). Numbers are in
[08](08-benchmark-results.md).

## The first ten minutes

| Step | 1.2.4 | This tree |
|---|---|---|
| See what it does without setting anything up | Not possible | `vaultly demo`: a made-up project, a refusal, a request, an approval, a receipt |
| Become the owner | `init`, then `human approve` with the password, again every 15 minutes unless told otherwise | `init`. Every owner command asks for the password; `human approve` is optional |
| Linux without a desktop keyring | Owner commands could not work | They work |
| Connect the agent | Three clients, one of them with a format that is going away | Eight clients, each with its own identity |
| Know what the agent may do | `vaultly policy list`; the agent asks `policy_info` | Also `vaultly agent inspect` for one agent and `policy explain` for one call. The agent can ask about a call before it makes it |
| Allow one deployment | Grant `deploy` for the whole vault | Approve this one request, or grant one target for some hours |
| Learn whether it worked | Exit code 0 as soon as the upload was accepted | A receipt: live, still running, or not confirmed |

**Still hard:**

1. **The password comes first.** Nothing useful happens before the person has chosen a
   master password and stored a credential. Varlock starts with a file and one command.
   The demo softens this; it does not remove it.
2. **`VAULTLY_HUMAN_MODE=1` in front of every owner command** is ugly and easy to forget.
   It exists because an agent in the same shell must never become the owner by accident.
   A separate program name (`vaultly-owner`) would be shorter, but agents would learn it.
   The terminal interface is the better answer for daily use.
3. **A Cloudflare token has to be made by hand**, with the right permissions out of a long
   list. The guide has a table for it. Creating the token through the API would need a
   token that is even more powerful.
4. **Package files are pinned.** After `npm install`, the agent is refused until the owner
   has adopted the target again. That is the point, and it will annoy people in active
   projects. The message says what changed and which command accepts it.

## The command line

What a user can rely on now, with a test for each:

- **Exit codes:** 0 done, 1 failed or a problem was found, 2 wrong usage, 3 sent but not
  finished. Preflight, health and project checks use 1, so they work in scripts.
- **`--json`** gives one object, with the same field names as the MCP tools. Diagnostics go
  to standard error.
- **Errors** say what happened, end with a code, and name the next command. A refusal has
  the reason as data.
- **Colors** stop when the output is a pipe, with `NO_COLOR` or `--no-color`. A closed pipe
  (`| head`) ends quietly.
- **Every command and flag in the documentation exists.** A test compares them.

Left as it is, on purpose: `run` (owner only, starts any program with credentials) next to
`exec` (named scripts for a target). The names are too similar, but renaming would break
scripts of people who upgrade.

## The terminal interface

`vaultly` without arguments opens a prompt: `/` searches the commands, Tab completes, and
the output stays in the terminal's scrollback. `/vaults` opens a full-screen browser with
one key for each view: vaults, requests, activity, health, targets and the Platform. A
request shows the same description as `vaultly approvals show`; approving asks for the
password. The keys for the current view are at the bottom. No view shows a stored value.

It was checked by driving the real program in a pseudo-terminal. Nobody outside the
project has used it yet. The next improvement would be to open on the requests when there
are any, since that is what an owner comes for.

## The agent

An agent meets Vaultly through tool names, descriptions and errors. What was changed so
that it needs fewer calls and no guessing:

- **It can ask first.** `policy_info` says who it is and what it may do; with a tool name
  it says whether that call would be allowed, and if not, what helps.
- **A refusal ends the guessing.** It carries `basis`, whether an approval can help, and the
  command for the owner. `invalid_request` now means "your mistake, correct it";
  before, a missing confirm word looked like a permission problem.
- **Unknown arguments are refused** and named. They used to be ignored, so a misspelled
  `target` went to production.
- **Preflight ends with `nextActions`**, in order.
- **A receipt says whether it is safe to repeat the call.**
- **Answers are data** with a declared schema, next to a short text for older clients.

The definitions of all tools fill part of every agent's context, whether it uses them or
not: about 4,400 tokens for what 1.3.0 has, against 3,500 for the 38 of 1.2.4. HashiCorp's Vault
server needs as much for 16 ([numbers](08-benchmark-results.md#compared-with-other-tools)).
Offering only some tools (`--toolsets`) was considered and left out: a client can already
switch tools off, and an agent that cannot see a tool cannot ask for approval either.

## Libraries for programs

No SDK. The reasons are in [ADR 7](06-proposed-architecture.md#adr-7-no-sdk-for-now).

## What to do next

1. Watch five people install it and deploy once. Every point above is an engineer's guess
   about somebody else's confusion.
2. Let `vaultly init` offer the next step itself: store the first credential, connect the
   client that is installed.
3. Let `target adopt` show the difference in the package files, not only that they changed.
4. Record the demo for the README.
