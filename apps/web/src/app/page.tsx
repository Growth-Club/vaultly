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
  { value: "0", label: "secret values returned to agents", href: "/security/" },
  { value: "AES-256-GCM", label: "encrypted local vaults", href: "/security/" },
  { value: "$0", label: "free · open source", href: "/pricing/" },
];

const loop = [
  { step: "01", title: "Ask", body: "The agent asks to do a job — list keys, add a key, or deploy a website. It never asks to see a key.", Icon: Bot },
  { step: "02", title: "Check", body: "Vaultly checks your rules first. It only allows the jobs you approved.", Icon: ShieldCheck },
  { step: "03", title: "Use", body: "Vaultly unlocks the vault inside its boundary and gives the key only to the approved tool — never to the chat.", Icon: LockKeyhole },
  { step: "04", title: "Record", body: "Every job is written to a tamper-evident log. You can check it at any time.", Icon: ListChecks },
];

const platforms = [
  { name: "macOS", role: "Apple silicon and Intel Macs", Icon: Apple },
  { name: "Linux", role: "Ubuntu, Debian, RHEL and other x86-64 distros", Icon: Terminal },
  { name: "Docker", role: "Run the Platform on any machine with Docker", Icon: Container },
  { name: "Cloudflare", role: "Workers, Pages and D1 on the free tier", Icon: Cloud },
  { name: "Your AI agent", role: "Claude Code, Cursor, Codex, or any MCP client", Icon: Bot },
];

const products = [
  {
    name: "Vaultly CLI",
    tag: "100% open source (MIT) · macOS & Linux",
    body: "A safe, encrypted vault on your own computer. Your AI agent connects to it and can use keys for approved jobs — but it can never read them. Deploys to Cloudflare Pages and Workers are built in.",
    href: "/docs/",
    cta: "Install the CLI",
    Icon: Terminal,
    points: ["AES-256-GCM vaults", "38 MCP tools", "Approved deployments"],
  },
  {
    name: "Vaultly Platform",
    tag: "Self-hosted · Cloudflare Workers & Docker",
    body: "Run this on your own server. Your team can see if the service is up and read a shared activity log. Your keys never leave your computer.",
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
          <p className="eyebrow"><Fingerprint size={17} aria-hidden="true" /> Credential infrastructure for agents</p>
          <h1>
            Let agents act.
            <br />
            <span className="hero-em">Never let them hold the key.</span>
          </h1>
          <p className="intro">
            AI agents need your keys to do real work. Vaultly lets them ask to use a key — without ever seeing it.
            Your keys stay encrypted on your computer, out of chats, prompts, and logs.
            Vaultly is free forever, open source, and easy to run on your own machine. No account needed.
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
            <span><ShieldCheck size={15} aria-hidden="true" /> You approve every job</span>
            <span><LockKeyhole size={15} aria-hidden="true" /> Keys stay on your computer</span>
            <span><ListChecks size={15} aria-hidden="true" /> Full activity log</span>
            <span><Server size={15} aria-hidden="true" /> Free to self-host</span>
          </div>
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
            <p>Simple names, no surprises: pick your computer, pick your agent. Vaultly fits in.</p>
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
              Every job an agent can do is a clear step. Vaultly checks it, does it safely, and writes it down.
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
            <p>Agents never see your keys. That is the whole idea.</p>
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
              Ask which keys you have. The agent sees only the names — never the values. It can add or change
              a key, but it can never read one back.
            </p>
            <Link href="/security/" className="text-link">Read the security model <ArrowRight size={15} aria-hidden="true" /></Link>
          </div>
          <figure className="example-terminal">
            <figcaption><Terminal size={15} aria-hidden="true" /> Example MCP session</figcaption>
            <pre tabIndex={0}><code>
              <span className="prompt">agent →</span>{' vault_keys({ vault: "demo" })\n'}
              <span className="out">{'{ "keys": ["EXAMPLE_TOKEN"], "vault": "demo" }'}</span>{'\n\n'}
              <span className="prompt">agent →</span>{' vault_add({ vault: "demo", key: "DEPLOY_TOKEN" })\n'}
              <span className="out">{'{ "status": "stored", "returned": null }'}</span>{'\n\n'}
              <span className="comment">{'# no tool returns a stored value'}</span>
            </code></pre>
          </figure>
        </div>
      </section>

      <section className="section tools-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">For agents</p>
            <h2>38 tools. No way to steal a key.</h2>
            <p>
              Agents can list key names, add keys, check Cloudflare, and deploy approved websites.
              There is no tool that shows a secret value — on purpose.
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
              change it, and run it. You do not need an account. No company holds your keys.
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
              <strong>Your keys stay yours</strong>
              <span>Vaults are local encrypted files. Self-hosting means no third party to trust.</span>
            </li>
          </ul>
        </div>
      </section>

      <section className="section cta-section">
        <div className="frame">
          <div className="cta-card">
            <div>
              <p className="eyebrow ink">Start in two minutes</p>
              <h2>Give your agent a boundary.</h2>
              <p>Install the CLI, make a vault, and connect your agent. Only allow more when you really mean it. Free forever and open source — run it all on your own machine.</p>
            </div>
            <div>
              <CommandBlock
                label="Install Vaultly"
                code={"curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.2.4/install-release.sh -o install-release.sh && bash install-release.sh v1.2.4\nexport PATH=\"$HOME/.local/bin:$PATH\"\nVAULTLY_HUMAN_MODE=1 vaultly init\nvaultly mcp"}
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
