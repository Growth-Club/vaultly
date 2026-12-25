# 12. Open-source growth

How Vaultly could find its first thousand active users and what that means for the
repository. State: 23 December 2026. There is no usage data: Vaultly has no telemetry,
and this page does not guess numbers for it.

## What is known

Star counts, read on 22 and 23 December 2026, show where people already are:

| Project | Stars | What it says |
|---|---|---|
| age, SOPS | 25,000 and 24,000 | Developers trust small, file-based tools that do one thing |
| gopass | 7,400 | The Unix password store still has an audience |
| dotenvx | 5,900 | `.env` is the everyday problem |
| Varlock | 5,600 | A tool that starts from `.env` files and mentions agents grows quickly |
| SecretSpec | 1,700 | So does a declaration of which credentials a project needs |
| Bitwarden Agent Access | 780 | A known name helps less than one would think, while the product is a preview |
| BlindVault, KeyValet | 3 and 1 | "The agent never sees the secret" does not attract anyone by itself |

The last row is the important one. Two projects make nearly the same promise as Vaultly,
one of them with stronger isolation, and hardly anyone knows them. The promise is
not the reason to try a tool. A task that gets easier is.

## Who to start with

People who already let Claude Code, Codex or a similar agent work in a repository that is
deployed to **Cloudflare**. They have the problem today: either they deploy by hand after
every agent session, or `CLOUDFLARE_API_TOKEN` is in the agent's environment. Vaultly
solves exactly this, without an account. Everyone else (AWS, Kubernetes, teams that
need SSO) should be told quickly that Vaultly is not for them.

## What they need to see

1. **In ten seconds:** "Let your agent deploy to Cloudflare without giving it the token."
   The first lines of the home page name this task.
2. **In one minute:** `vaultly demo`, without a store, an account or a key. It shows a
   refusal, a request, an approval and a receipt.
3. **In five minutes:** a real preview deployment through their own agent.
   [Scenario B01](08-benchmark-results.md) counts the steps.

What stops people today, in the order they meet it: no build for Linux on ARM, a
warning from macOS because the program is not signed, a master password before anything
useful happens, a Cloudflare token to create by hand, and no example with a real
account.

## The first thousand users

Things to do in this order, because each one gives the next something to point to:

1. Release what is in this tree, with a recorded run against a real test account.
2. Write one guide for one search: "deploy Cloudflare Workers from Claude Code without
   sharing the API token". Then the same for Pages with D1, and for Codex.
3. List Vaultly in the [MCP registry](https://github.com/modelcontextprotocol/registry) and
   in the plugin or extension lists of the clients that have one.
4. Publish the comparison and the threat model as they are. A page that says "a program
   that runs as you can read the store" earns more trust in this field than a promise.
5. Answer questions where Cloudflare developers and agent users already talk. Do not
   post the same announcement everywhere.
6. Ask the first twenty users the same three questions: what did you deploy, where did you
   stop, what did you do before.

What to measure without telemetry: release downloads, clones, questions and issues from
people who are not maintainers, and packages that mention Vaultly.

**A thousand stars** follow from the same work and are not a goal. What moves them in
comparable projects is a short recording at the top of the README and one good article,
not a feature.

## The repository

| Item | State |
|---|---|
| Licence, security policy, contributing guide, architecture | There; tests check the last three |
| Code owners, dependency audits | There, extended in this tree. Dependency updates are made by hand |
| Issue forms, pull request template | Added in this tree |
| Changelog with upgrade notes | There |
| Code of conduct | Missing. It needs a person who receives reports, so the owner has to name one |
| Labels and starter issues | Proposed below; creating them is an external action |
| Public roadmap | [03](03-feature-gap-analysis.md#backlog); publish it as issues or a discussion when the owner agrees |

**Labels:** `area: cli`, `area: mcp`, `area: deploy`, `area: platform`, `area: website`,
`area: docs`, `provider`, `good first issue`, `help wanted`, `needs reproduction`,
`needs decision`. No label for security problems: those go through the private channel.

**Good first issues**, each with a clear end:

- Complete the names of vaults and targets in the shell; today only commands complete.
- A guide for dev containers: what may be mounted, and what must stay outside.
- Packages for Nix and Arch Linux that take the released files and check their sums.
- A short terminal recording of `vaultly demo` for the README.
- GitLab variables as an outbound copy (`help wanted`, larger, described in
  [09](09-provider-integrations.md)).

## Can it stay free

Yes, as long as it stays small. There are no servers to pay for: the store is local, the
Platform is run by its users, and the website is static. The cost is time: dependency
updates, security reports, and provider APIs that change. That argues for five providers
that work over twenty that half work. If money is ever needed, sponsorship and paid
support fit the promise. A paid tier that locks features, and a hosted service that
people depend on, do not.
