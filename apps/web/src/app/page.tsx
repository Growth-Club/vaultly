import Link from "next/link";
import {
  Apple,
  ArrowRight,
  ArrowUpRight,
  Bot,
  Braces,
  Cloud,
  Container,
  Fingerprint,
  ListChecks,
  LockKeyhole,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  Workflow,
} from "lucide-react";
import BoundaryDiagram from "@/components/BoundaryDiagram";
import CommandBlock from "@/components/CommandBlock";
import { HOME_DESCRIPTION, pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({ description: HOME_DESCRIPTION, path: "/" });

const stats = [
  { value: "38", label: "agent tools over MCP", href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/mcp-tools.md" },
  { value: "0", label: "tools that return a stored value", href: "/security/" },
  { value: "AES-256-GCM", label: "encrypted local vaults", href: "/security/" },
  { value: "$0", label: "free · open source", href: "/pricing/" },
];

const loop = [
  { step: "01", title: "Ask", body: "The agent calls a tool: list key names, store a new key, deploy a registered website. No tool reads a value.", Icon: Bot },
  { step: "02", title: "Check", body: "Vaultly checks your policy. Names and new keys are allowed from the start. A deploy or a change at Cloudflare needs your grant.", Icon: ShieldCheck },
  { step: "03", title: "Use", body: "Vaultly unlocks the vault and calls the provider itself. The exception is a script of your own, such as a Worker’s deploy: it runs with that project’s token.", Icon: LockKeyhole },
  { step: "04", title: "Record", body: "Names and outcomes go into a tamper-evident log on your computer. Values do not.", Icon: ListChecks },
];

const platforms = [
  { name: "macOS", role: "Apple silicon and Intel Macs", Icon: Apple },
  { name: "Linux", role: "x86-64 with glibc 2.34 or newer: Ubuntu, Debian, RHEL", Icon: Terminal },
  { name: "Docker", role: "Run the Platform on any machine with Docker", Icon: Container },
  { name: "Cloudflare", role: "Workers, Pages and D1 on the free tier", Icon: Cloud },
  { name: "Your AI agent", role: "Claude Code, Cursor, Codex, or any MCP client", Icon: Bot },
];

const products = [
  {
    name: "Vaultly CLI",
    tag: "100% open source (MIT) · macOS & Linux",
    body: "Encrypted vaults on your own computer, and an MCP server your agent connects to. The agent works with names and results. Deploys to Cloudflare Pages and Workers are built in, and single keys can be copied to GitHub Actions or Vercel.",
    href: "/docs/",
    cta: "Install the CLI",
    Icon: Terminal,
    points: ["AES-256-GCM vaults", "38 MCP tools", "Approved deployments"],
  },
  {
    name: "Vaultly Platform",
    tag: "Self-hosted · Cloudflare Workers & Docker",
    body: "Optional, and early: a small service your team can host for a shared event log and a list of vault names. It has no endpoint for a credential. The CLI does not need it.",
    href: "/self-hosted/",
    cta: "Deploy Platform",
    Icon: Server,
    points: ["Durable Object audit log", "D1 + Drizzle metadata", "Viewer and admin tokens"],
  },
];

const stack = [
  { name: "Pages", role: "This website", Icon: Cloud },
  { name: "Workers", role: "Platform API", Icon: Workflow },
  { name: "D1", role: "Team metadata, Drizzle migrations", Icon: Braces },
  { name: "Durable Objects", role: "Serialized audit writes", Icon: RefreshCw },
];

const tools: [string, string][] = [
  ["vault_keys", "names and expiry only"],
  ["vault_add", "write-only"],
  ["vault_rotate", "write-only"],
  ["cf_health", "validate, never print"],
  ["deploy_target", "approved target only"],
  ["policy_info", "what am I allowed to do"],
];

export default function Home() {
  return (
    <>
      <section className="hero frame">
        <div className="hero-copy">
          <p className="eyebrow"><Fingerprint size={17} aria-hidden="true" /> Credential manager for AI coding agents</p>
          <h1>
            Let agents act.
            <br />
            <span className="hero-em">Without handing them the key.</span>
          </h1>
          <p className="intro">
            Claude Code, Codex, Cursor and other agents can ask to deploy your Cloudflare project or to copy a secret
            to GitHub Actions. Vaultly checks the permissions you set, uses the credential itself and answers with the
            result, never with the stored value. Free forever and open source. No account.
          </p>
          <div className="actions">
            <Link href="/docs/" className="action primary">
              Install the CLI <ArrowRight size={17} aria-hidden="true" />
            </Link>
            <Link href="/agents/" className="action ghost">
              I&apos;m an agent <ArrowUpRight size={17} aria-hidden="true" />
            </Link>
          </div>
          <div className="hero-trust">
            <span><ShieldCheck size={15} aria-hidden="true" /> You set the permissions</span>
            <span><LockKeyhole size={15} aria-hidden="true" /> Vaults are encrypted files on your computer</span>
            <span><ListChecks size={15} aria-hidden="true" /> Tamper-evident log</span>
          </div>
          <p className="hero-limit">
            Vaultly is not a sandbox. A program that runs as your user can still reach what you can.{" "}
            <Link href="/security/#master-password">What that means</Link>
          </p>
        </div>
        <BoundaryDiagram />
      </section>

      <section className="stats-bar" aria-label="Vaultly in numbers">
        <ul className="frame">
          {stats.map((stat) => (
            <li key={stat.label}>
              <a href={stat.href}>
                <strong>{stat.value}</strong>
                <span>{stat.label}</span>
              </a>
            </li>
          ))}
        </ul>
      </section>

      <section className="section platforms-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">Runs on · Works with</p>
            <h2>Made to run where you work.</h2>
            <p>There is no Windows and no Linux ARM64 build yet.</p>
          </div>
          <ul className="stack-grid">
            {platforms.map(({ name, role, Icon }) => (
              <li key={name}>
                <Icon aria-hidden="true" />
                <strong>{name}</strong>
                <span>{role}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="section loop-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">How it works</p>
            <h2>Made for AI agents, step by step.</h2>
            <p>
              An agent gets a fixed set of operations, not a credential to use as it likes.
            </p>
          </div>
          <ol className="loop-grid">
            {loop.map(({ step, title, body, Icon }) => (
              <li key={step}>
                <div className="loop-top">
                  <span className="loop-step">{step}</span>
                  <Icon className="loop-icon" aria-hidden="true" />
                </div>
                <h3>{title}</h3>
                <p>{body}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="section products-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">The products</p>
            <h2>Two parts. Same promise.</h2>
            <p>The CLI is the product. The Platform is an optional extra for teams.</p>
          </div>
          <div className="product-grid">
            {products.map(({ name, tag, body, href, cta, Icon, points }) => (
              <article key={name}>
                <Icon className="product-icon" aria-hidden="true" />
                <p className="product-type">{tag}</p>
                <h3>{name}</h3>
                <p className="product-body">{body}</p>
                <ul className="product-points">
                  {points.map((point) => <li key={point}>{point}</li>)}
                </ul>
                <Link className="text-link" href={href}>{cta} <ArrowRight size={15} aria-hidden="true" /></Link>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="section boundary-section">
        <div className="frame boundary">
          <div className="boundary-copy">
            <p className="eyebrow">Inside the CLI</p>
            <h2>What the agent sees.</h2>
            <p>
              The agent can store a key, and then sees its name. Vaultly has no tool that reads it back.
              What you have not allowed is refused, and the answer names the grant that is missing.
            </p>
            <Link href="/security/" className="text-link">Read the security model <ArrowRight size={15} aria-hidden="true" /></Link>
          </div>
          <figure className="example-terminal">
            <figcaption><Terminal size={15} aria-hidden="true" /> From a session with 1.2.4, shortened</figcaption>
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

      <section className="section tools-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">For agents</p>
            <h2>38 tools. None returns a stored value.</h2>
            <p>
              Agents can list key names, add keys, check Cloudflare and deploy registered projects.
              No tool shows a secret, runs a command the agent wrote, or sends a request of its choice.
            </p>
          </div>
          <div className="tool-grid">
            {tools.map(([name, note]) => (
              <div key={name} className="tool-chip">
                <code>{name}</code>
                <span>{note}</span>
              </div>
            ))}
          </div>
          <a className="text-link" href="https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/mcp-tools.md">
            Full MCP tool reference <ArrowUpRight size={15} aria-hidden="true" />
          </a>
        </div>
      </section>

      <section className="section stack-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">Built on Cloudflare</p>
            <h2>Runs on free Cloudflare services.</h2>
            <p>This website and the Platform run on free Cloudflare services. Your vault stays on your own computer.</p>
          </div>
          <ul className="stack-grid">
            {stack.map(({ name, role, Icon }) => (
              <li key={name}>
                <Icon aria-hidden="true" />
                <strong>{name}</strong>
                <span>{role}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="section oss-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">Free · Open source · Self-hosted</p>
            <h2>Free forever. Open source. Run it yourself.</h2>
            <p>
              Vaultly is free, and it always will be. The code is open source (MIT), so anyone can read it,
              change it, and run it. There is no hosted vault and no account.
            </p>
          </div>
          <ul className="stack-grid">
            <li>
              <Braces aria-hidden="true" />
              <strong>Read every line</strong>
              <span>MIT source on GitHub — fork it, audit it, modify it.</span>
            </li>
            <li>
              <Server aria-hidden="true" />
              <strong>Self-host anywhere</strong>
              <span>CLI on macOS/Linux; Platform on Cloudflare Workers or Docker Compose.</span>
            </li>
            <li>
              <ShieldCheck aria-hidden="true" />
              <strong>No telemetry</strong>
              <span>Vaultly talks to the providers you use, and to your own Platform if you connect one.</span>
            </li>
          </ul>
        </div>
      </section>

      <section className="section cta-section">
        <div className="frame">
          <div className="cta-card">
            <div>
              <p className="eyebrow ink">Start here</p>
              <h2>Give your agent a boundary.</h2>
              <p>Install the CLI, create a vault and connect your agent. The last line is for Claude Code; the quickstart has the entry for other clients.</p>
            </div>
            <div>
              <CommandBlock
                label="Install Vaultly"
                code={"curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.2.4/install-release.sh -o install-release.sh && bash install-release.sh v1.2.4\nexport PATH=\"$HOME/.local/bin:$PATH\"\nVAULTLY_HUMAN_MODE=1 vaultly init\nclaude mcp add --scope user vaultly -- vaultly mcp"}
              />
              <div className="cta-actions">
                <Link href="/docs/" className="action primary">CLI quickstart <ArrowRight size={16} aria-hidden="true" /></Link>
                <Link href="/self-hosted/" className="action ghost">Self-host Platform</Link>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
