import Link from "next/link";
import {
  ArrowRight,
  ArrowUpRight,
  Bot,
  Braces,
  Cloud,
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
import { HOME_DESCRIPTION, pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({ description: HOME_DESCRIPTION, path: "/" });

const stats = [
  { value: "38", label: "agent tools over MCP", href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/mcp-tools.md" },
  { value: "0", label: "secret values returned to agents", href: "/security/" },
  { value: "AES-256-GCM", label: "encrypted, local-first vaults", href: "/security/" },
  { value: "$0", label: "completely free · MIT open source · self-host it yourself", href: "/pricing/" },
];

const loop = [
  { step: "01", title: "Request", body: "The agent asks for an operation, not a value: list keys, add a credential, deploy a target.", Icon: Bot },
  { step: "02", title: "Scope", body: "Vaultly checks the sealed owner policy against the caller, vault, and operation before touching anything.", Icon: ShieldCheck },
  { step: "03", title: "Broker", body: "The vault unseals only inside the boundary. Credentials are injected into approved subprocesses, never the conversation.", Icon: LockKeyhole },
  { step: "04", title: "Prove", body: "Every request lands in a hash-chained audit log, locally and on the Platform you control.", Icon: ListChecks },
];

const products = [
  {
    name: "Vaultly CLI",
    tag: "100% open source (MIT) · macOS & Linux",
    body: "An encrypted local vault, a sealed agent policy, and the MCP server your coding agent talks to. Deploy targets for Cloudflare Pages and Workers are built in.",
    href: "/docs/",
    cta: "Install the CLI",
    Icon: Terminal,
    points: ["AES-256-GCM vaults", "38 MCP tools", "Approved deployments"],
  },
  {
    name: "Vaultly Platform",
    tag: "Self-hosted · Cloudflare Workers & Docker",
    body: "The completely open-source, self-hostable control plane: shared audit events, service status, and a D1 metadata registry. Anyone can run it on their own infrastructure.",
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
            Vaultly is the credential boundary between AI agents and everything they touch. Agents request
            approved operations over MCP. Your keys stay encrypted on your machine, out of prompts, logs, and context.
            It is completely free and open source (MIT), and built to be self-hosted — no account required.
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
            <span><ShieldCheck size={15} aria-hidden="true" /> Policy-scoped</span>
            <span><LockKeyhole size={15} aria-hidden="true" /> Local-first</span>
            <span><ListChecks size={15} aria-hidden="true" /> Audited</span>
            <span><Server size={15} aria-hidden="true" /> Self-hostable</span>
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

      <section className="section loop-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">The loop</p>
            <h2>Agent native is an architecture, not a chatbot.</h2>
            <p>
              Vaultly is built around the operations an agent actually performs. Every capability is a
              typed tool with a policy check and an audit entry, so autonomy has a shape you can inspect.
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
            <h2>Two halves of one boundary.</h2>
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
              Ask which credentials are available. The agent gets names and metadata, enough to refer to a
              key, never enough to read it. Write-only tools mean an agent can create or rotate a credential
              without ever receiving one back.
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
            <p className="eyebrow ink">MCP surface</p>
            <h2>A small surface, on purpose.</h2>
            <p>
              Agents get 38 tools grouped into metadata, write-only credentials, Cloudflare discovery,
              approved deployment, and policy. There is no generic shell and no way to ask for a value.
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
            <h2>Free-tier services, serious boundaries.</h2>
            <p>The website, API, and metadata plane run on Cloudflare&apos;s free services. Vaults do not leave your machine.</p>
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
            <h2>Completely free. Completely open source. Self-host it yourself.</h2>
            <p>
              Vaultly costs nothing: MIT-licensed end to end — CLI, MCP server, website, and Platform — with no
              paid tiers and nothing to buy. There is no hosted account to sign up for and no vendor holding your
              keys: fork it, audit it, and run it on your own machine and infrastructure.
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
              <p>Install the CLI, create a vault, and connect it over MCP. Grant more only when you mean it. Completely free and open source under MIT — self-host the CLI and Platform on your own infrastructure.</p>
            </div>
            <div className="cta-terminal">
              <pre tabIndex={0}><code>
                <span className="prompt">$</span>{' curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.2.4/install-release.sh -o install-release.sh\n'}
                <span className="prompt">$</span>{' bash install-release.sh v1.2.4\n'}
                <span className="prompt">$</span>{' vaultly init\n'}
                <span className="prompt">$</span>{' vaultly mcp'}
              </code></pre>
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
