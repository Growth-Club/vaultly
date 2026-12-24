# 14. Founder summary

Written for the owner. State: 23 December 2026. The evidence is in the other thirteen
documents; this one gives conclusions. What it says about other products comes from their
documentation, and from running three of them locally.

## In one minute

Vaultly does one thing nobody else does completely: **an agent can ask for a deployment, the
owner approves exactly that deployment, and a receipt says what the provider confirmed**,
all on one machine and without an account. Hiding the value from the agent is no longer
special. At least five products do that.

The engineering is ahead of the proof. Everything passes against simulated providers, and
nothing in this tree has deployed to a real account. There is no usage data either, so
nobody can say what people do with it. The next month should go into one real deployment,
one release and twenty conversations, not into more features.

**The three risks that matter:**

1. **An agent that runs as you can reach what you can reach.** Vaultly says so openly.
   KeyValet and 1Password isolate more. The broker is a start, on Linux only.
2. **One provider.** Someone who does not deploy to Cloudflare has little reason to come.
3. **Much code for a small team.** `engine.rs`, `main.rs` and `vault.rs` alone hold almost
   30,000 lines, tests included.

## What to do

| When | What |
|---|---|
| Now | Review this change. Deploy one Pages project and one Worker with D1 from a test account. Open a pull request so that macOS CI runs |
| Next release | This tree as 1.3.0, a Linux build that starts without a warning on older systems, Linux ARM64, a recording of the demo |
| 30 days | Two guides (Workers and Pages with D1 from Claude Code), a listing in the MCP registry, five people watched while they install it |
| 60 days | Netlify and GitLab. Narrower defaults, if users agree. Fix what the five people stumbled over |
| 90 days | Neon with real rotation. Pages deployments through the broker. Decide about macOS signing |
| Later | Approval from another device, team activity in the Platform: only if users ask |

## The 38 questions

**1. Strongest feature?** The approved operation: request, preview, decision, verification,
receipt. Its parts exist elsewhere; the whole does not.

**2. Biggest weakness?** Isolation from code that runs as the same user. In practice, the
missing real-world use weighs just as much.

**3. Closest competitor?** Infisical Agent Vault by promise. Varlock's proxy by audience:
free, open source, on the developer's machine.

**4. Technically strongest competitor?** HashiCorp Vault and OpenBao for infrastructure.
For agents on a laptop, KeyValet's design, though it is new and hardly used.

**5. Best developer experience?** Doppler for teams, Varlock for one repository.

**6. Best approval experience?** 1Password: a system prompt with a fingerprint. It approves
access to an environment, though, not an operation. Vaultly shows more and asks for more
typing.

**7. Strongest agent integration?** In breadth, the proxies (Infisical Agent Vault, Varlock):
they work with any HTTP API. In depth, from the request of one task to its confirmed
result, Vaultly.

**8. Ten most valuable missing features?** In order: a provider proven with a real account;
deployments with isolation; Linux ARM64; Netlify; GitLab; real rotation (Neon); a signed
macOS build; narrower defaults; approval from another device; team activity.

**9. Implement immediately?** The first is a test, not a feature. Then ARM64 together with
the build fix.

**10. Avoid on purpose?** A generic HTTP proxy, a "run any command" tool, reading values for
agents, a hosted service, paid tiers, a password manager's features, dynamic database
credentials, a desktop app.

**11. How to beat Infisical Agent Vault?** Not at its own game. It covers any HTTP API and
Vaultly will not. Win where it says it does not focus: an agent on a laptop, without an
account, finishing one deployment.

**12. A better local experience than 1Password?** For passwords, no. For "let my agent deploy
this", yes: free, open, and the approval shows the operation. 1Password's fingerprint
prompt stays more comfortable.

**13. Compete with Doppler?** No. It distributes configuration to teams and servers. Make
moving over easy (`vaultly import` reads its export) and leave the rest.

**14. Complement HashiCorp Vault and OpenBao?** Yes. They keep the credentials of servers,
Vaultly those of a developer and an agent. Reading one credential from OpenBao at the
moment of use would be a sensible later integration.

**15. How to improve isolation?** Separate OS users: the agent as one, the store as another.
That is the broker. The next step is a third user for repository scripts.

**16. An optional local broker?** Yes, optional and experimental, as it is now.

**17. A desktop app?** No.

**18. Prioritize the terminal interface?** Keep it, do not grow it. One improvement is worth
making: open on the requests when there are any.

**19. Extensions for VS Code and Cursor?** No. Both speak MCP.

**20. Windows?** Not now. Locks, file permissions and the credential store are Unix code. It
is weeks of work, and nobody has asked.

**21. Linux ARM64?** Yes, in the next release. GitHub's ARM machines are free for public
repositories.

**22. Which five providers?** Netlify, GitLab, Neon, Vercel deployments, Supabase.

**23. TypeScript or Python libraries?** No. A program can use the CLI's JSON or MCP. A
library that hands out values would break the promise.

**24. Docker MCP Gateway?** No. The project was archived on 17 December 2026.

**25. Easier for Claude Code and Codex users?** Done in this tree: one command prints the
right configuration, each client gets its own identity, and the agent learns from a
refusal what to do. Still missing: a plugin listing, so that they find Vaultly at all.

**26. Shorter onboarding?** `init` now names the next steps. It could also offer to do them.
The demo shows the result before any setup.

**27. Flagship demo?** `vaultly demo`: a minute to read, no account, no key.

**28. First 1,000 active developers?** People who let an agent work on something that runs on
Cloudflare. One guide for one search, then answers where they already talk.
[12](12-open-source-growth.md) has the plan.

**29. First 1,000 stars?** The same work, plus a recording at the top of the README. Two
projects with almost the same promise have one and three stars, so the promise alone does
nothing.

**30. What lasts?** Knowing the operation. Adding an approval button to a proxy is easy;
knowing that a migration is pending, that a preview must not touch production, and that
Cloudflare has not finished yet takes work for each provider.

**31. Which claims to clarify?** Say "the value is not returned through Vaultly", never "the
agent cannot get it". Say that deploy scripts of a Worker see the credential. Say that
providers are tested against a simulation, until that changes. The website and the
documents now do.

**32. Existing features that were poorly documented?** `import --dry-run`, `diff` and
`schedule print`: neither the README nor the command reference of 1.2.4 mentions them. The
search for stored values in build output was only in the command reference.

**33. What prevents adoption?** Only Cloudflare, no ARM build, a password before any benefit, a
token made by hand, and no published example with a real account.

**34. Priority of the next release?** Ship this tree after one real deployment.

**35. Sustainable as free MIT software?** Yes, because it needs no servers. The limit is the
time of its maintainers, so keep the number of providers small. Sponsorship fits, locked
features do not.

**36. Highest value for a small team?** One real deployment as a test that is repeated
before each release; ARM64; two guides; splitting `engine.rs` where it hurts next.

**37. Why choose Vaultly today?** You let an agent work on a Cloudflare project and do not want
to put the token into its environment or deploy by hand.

**38. Why keep using it every day?** Because approving a deployment takes less time than doing
it, and tomorrow the receipt still says what happened. If that turns out not to be true for
the first twenty users, change the product, not the text.
