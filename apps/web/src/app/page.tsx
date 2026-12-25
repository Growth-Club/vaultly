import Link from "next/link";
import CommandBlock from "@/components/CommandBlock";
import Switch, { type SwitchState } from "@/components/Switch";
import HeroStage from "@/components/HeroStage";
import { HeroTiles, Tile } from "@/components/Tiles";
import { HOME_DESCRIPTION, REPO_URL, pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({ description: HOME_DESCRIPTION, path: "/" });

const TOOLS_URL = `${REPO_URL}/blob/main/apps/cli/docs/mcp-tools.md`;

const permissions: { state: SwitchState; title: string; items: [label: string, tool?: string][] }[] = [
  {
    state: "on",
    title: "On from the start",
    items: [
      ["List key names and expiry dates", "vault_keys"],
      ["Store a new key", "vault_add"],
      ["Replace a key", "vault_rotate"],
      ["Check that a Cloudflare token works", "cf_health"],
    ],
  },
  {
    state: "off",
    title: "Off until you grant it",
    items: [
      ["Deploy a registered project", "deploy_target"],
      ["Copy one secret to GitHub Actions", "github_secret_sync"],
      ["Copy one secret to Vercel", "vercel_env_sync"],
      ["Set or delete a Worker’s secrets", "cf_secrets"],
    ],
  },
  {
    state: "none",
    title: "No tool can do it",
    items: [
      ["Read a stored value back"],
      ["Run a command the agent wrote"],
      ["Send a request of its own choice"],
    ],
  },
];

// Clients and providers from apps/cli/docs/clients.md and the released tools.
const worksWith = ["Claude Code", "Codex", "Cursor", "Gemini CLI", "VS Code", "OpenCode", "Zed", "Cloudflare", "GitHub Actions", "Vercel"];

const steps: { title: string; body: string; tile: [kind: string, back: number, front: number] }[] = [
  { title: "Ask", body: "The agent calls a tool: list key names, store a new key, deploy a registered website. No tool reads a value.", tile: ["1", 2, 0] },
  { title: "Check", body: "Vaultly checks your policy. Names and new keys are allowed from the start. A deploy or a change at Cloudflare needs your grant, or your approval for that one call.", tile: ["h", 3, 0] },
  { title: "Use", body: "Vaultly unlocks the vault and calls the provider itself. The exception is a script of your own, such as a Worker’s deploy: it runs with that project’s token.", tile: ["k", 0, 1] },
  { title: "Record", body: "You get a receipt: what happened, and what the provider confirmed. Names and outcomes go into a tamper-evident log on your computer. Values do not.", tile: ["o", 1, 0] },
];

const facts = [
  { value: "43", label: "agent tools over MCP", href: TOOLS_URL },
  { value: "0", label: "tools that return a stored value", href: "/security/" },
  { value: "256-bit", label: "AES-GCM encryption, in files on your computer", href: "/security/" },
  { value: "$0", label: "free and open source, no account", href: "/pricing/" },
];

const platforms = [
  { name: "Your computer", role: "macOS on Apple silicon and Intel. Linux on x86-64 with glibc 2.34 or newer. There is no Windows and no Linux ARM64 build yet." },
  { name: "Your agent", role: "Claude Code, Codex, Cursor, or any other MCP client." },
  { name: "Your code", role: "Every line is on GitHub under the MIT licence. Read it, change it and run it yourself." },
  { name: "No telemetry", role: "Vaultly talks to the providers you use, and to your own Platform if you connect one." },
];

export default function Home() {
  return (
    <>
      <section className="hero">
        <div className="hero-copy">
          <h1>Let agents act. Without handing them the key.</h1>
          <p className="intro">
            Claude Code, Codex, Cursor and other agents can ask to deploy your Cloudflare project or to copy a secret
            to GitHub Actions. Vaultly checks the permissions you set, uses the credential itself and answers with the
            result, never with the stored value.
          </p>
          <div className="actions">
            <Link href="/docs/" className="action primary">Install the CLI</Link>
            <Link href="/agents/" className="action secondary">I’m an agent</Link>
          </div>
          <p className="hero-limit">
            Vaultly is not a sandbox. A program that runs as your user can still reach what you can.{" "}
            <Link href="/security/#master-password">What that means</Link>
          </p>
        </div>
        <HeroStage><HeroTiles /></HeroStage>
      </section>

      <section className="works-with frame" aria-labelledby="works-with">
        <h2 id="works-with">Works with</h2>
        <ul>
          {worksWith.map((name) => <li key={name}>{name}</li>)}
        </ul>
      </section>

      <section className="permissions" aria-labelledby="permissions">
        <h2 id="permissions" className="sr-only">What your agent may do</h2>
        <div className="permission-blocks">
          {permissions.map(({ state, title, items }) => (
            <div key={state} className={`permission-block block-${state}`}>
              <h3>{title}</h3>
              <ul>
                {items.map(([label, tool]) => (
                  <li key={label}>
                    <Switch state={state} />
                    <span>{label}{tool && <code>{tool}</code>}</span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>

      <section className="section frame" aria-labelledby="how">
        <h2 id="how">An agent gets a fixed set of operations, not a credential to use as it likes.</h2>
        <ol className="columns flow">
          {steps.map(({ title, body, tile: [kind, back, front] }) => (
            <li key={title}>
              <Tile kind={kind} back={back} front={front} />
              <h3>{title}</h3>
              <p>{body}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="section band" aria-labelledby="sees">
        <div className="frame split">
          <div>
            <h2 id="sees">What the agent sees</h2>
            <p>
              The agent can store a key, and then sees its name. Vaultly has no tool that reads it back.
              What you have not allowed is refused, and the answer names the grant that is missing.
            </p>
            <p><Link href="/security/" className="text-link">Read the security model</Link></p>
          </div>
          <figure className="terminal">
            <figcaption>What 1.3.0 answers, shortened</figcaption>
            <pre tabIndex={0}><code>
              <span className="prompt">agent →</span>{' vault_add({ vaultName: "demo", key: "DEPLOY_TOKEN", … })\n'}
              <span className="out">{"✓ Stored 'DEPLOY_TOKEN' in 'demo'. Encrypted. Cannot be read back."}</span>{'\n\n'}
              <span className="prompt">agent →</span>{' vault_keys({ vaultName: "demo" })\n'}
              <span className="out">{"Keys in 'demo':\n  - DEPLOY_TOKEN"}</span>{'\n\n'}
              <span className="prompt">agent →</span>{' vault_export_encrypted({ vaultName: "demo", … })\n'}
              <span className="out">{"✗ Policy denied: agent 'mcp-agent' cannot perform\n  'export_encrypted' on vault 'demo'. The owner can grant it …"}</span>
            </code></pre>
          </figure>
        </div>
      </section>

      <section className="section frame" aria-label="Vaultly in numbers">
        <ul className="facts">
          {facts.map(({ value, label, href }) => (
            <li key={label}><a href={href}><strong>{value}</strong><span>{label}</span></a></li>
          ))}
        </ul>
      </section>

      <section className="section frame products" aria-labelledby="products">
        <h2 id="products">The CLI is the product. The Platform is an optional extra for teams.</h2>
        <div className="product-grid">
          <article className="product product-main">
            <h3>Vaultly CLI</h3>
            <p>
              Encrypted vaults on your own computer, and an MCP server your agent connects to. The agent works with
              names and results. Deploys to Cloudflare Pages and Workers are built in, and single keys can be copied to
              GitHub Actions or Vercel.
            </p>
            <Link className="text-link" href="/docs/">Install the CLI</Link>
          </article>
          <article className="product">
            <h3>Vaultly Platform</h3>
            <p>
              Early: a small service your team can host for a shared event log and a list of vault names. It has no
              endpoint for a credential, and the CLI does not need it. Runs on Docker or on Cloudflare’s free tier.
            </p>
            <Link className="text-link" href="/self-hosted/">Host the Platform</Link>
          </article>
        </div>
      </section>

      <section className="section frame" aria-labelledby="yours">
        <h2 id="yours">Free forever, and yours to run</h2>
        <ul className="columns">
          {platforms.map(({ name, role }) => (
            <li key={name}>
              <h3>{name}</h3>
              <p>{role}</p>
            </li>
          ))}
        </ul>
      </section>

      <section className="section band" aria-labelledby="start">
        <div className="frame split">
          <div>
            <h2 id="start">Give your agent a boundary</h2>
            <p>Install the CLI, create a vault and connect your agent. The last line is for Claude Code; the quickstart has the entry for other clients.</p>
            <div className="actions">
              <Link href="/docs/" className="action primary">CLI quickstart</Link>
              <Link href="/self-hosted/" className="action secondary">Host the Platform</Link>
            </div>
          </div>
          <CommandBlock
            label="Install Vaultly"
            code={"curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.3.0/install-release.sh -o install-release.sh && bash install-release.sh v1.3.0\nexport PATH=\"$HOME/.local/bin:$PATH\"\nVAULTLY_HUMAN_MODE=1 vaultly init\nclaude mcp add --scope user vaultly -- vaultly mcp"}
          />
        </div>
      </section>
    </>
  );
}
