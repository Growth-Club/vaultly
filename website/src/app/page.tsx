import Image from "next/image";
import Link from "next/link";
import { Fingerprint, Server, ShieldCheck, SquareTerminal, KeyRound, ListChecks } from "lucide-react";
import Nav from "@/components/Nav";
import Footer from "@/components/Footer";

export default function Home() {
  return (
    <div className="launch">
      <Nav />
      <main>
        <section className="launch-hero frame">
          <div className="hero-copy">
            <p className="eyebrow"><Fingerprint size={17} aria-hidden="true" /> Agent credential management</p>
            <h1>Let agents deploy.<br /><em>Keep your keys.</em></h1>
            <p className="intro">Vaultly lets coding agents use credentials for approved work. Your tokens stay encrypted on your machine and out of the conversation.</p>
            <div className="actions">
              <Link href="/docs/" className="action mint"><SquareTerminal size={18} />Install the CLI</Link>
              <Link href="/self-hosted/" className="action outline"><Server size={18} />Set up Platform</Link>
            </div>
          </div>
          <div className="hero-art">
            <Image src="/vault-assembly.webp" width={1200} height={1200} sizes="(max-width: 760px) 94vw, 44vw" preload alt="" />
          </div>
        </section>
        <div className="spec-bar"><ul className="frame specs">
          <li><KeyRound />Local encrypted vault</li>
          <li><ShieldCheck />Policy-scoped operations</li>
          <li><ListChecks />Verifiable audit log</li>
        </ul></div>
        <section className="product-section" id="install">
          <div className="frame">
            <p className="eyebrow ink">The products</p>
            <h2>Start where you work.</h2>
            <div className="product-grid">
              <article>
                <SquareTerminal className="product-icon" aria-hidden="true" />
                <p className="product-type">Open source · macOS &amp; Linux</p>
                <h3>Vaultly CLI</h3>
                <p>Give your coding agent an encrypted local vault. Connect it over MCP to inspect key names, check a deployment target, or run an approved deploy.</p>
                <Link className="text-link" href="/docs/">Open the CLI quickstart</Link>
              </article>
              <article>
                <Server className="product-icon" aria-hidden="true" />
                <p className="product-type">Cloudflare Workers · Docker Compose</p>
                <h3>Vaultly Platform</h3>
                <p>Run a team service on your infrastructure. Viewers can check service status. Admins can record and review team events in a persistent log.</p>
                <Link className="text-link" href="/self-hosted/">Open the platform quickstart</Link>
              </article>
            </div>
          </div>
        </section>
        <section className="boundary frame">
          <div>
            <p className="eyebrow">Inside the CLI</p>
            <h2>What the agent sees.</h2>
            <p>Ask which credentials are available in a vault. The CLI returns the names so your agent can refer to a key while its value stays private.</p>
            <Link href="/security/" className="text-link">Read the security model</Link>
          </div>
          <figure className="example-terminal">
            <figcaption><SquareTerminal size={16} />Example session</figcaption>
            <pre><code><span>$ </span>vaultly list demo --json{"\n\n"}{'{\n  "keys": ["EXAMPLE_TOKEN"],\n  "vault": "demo"\n}'}</code></pre>
          </figure>
        </section>
      </main>
      <Footer />
    </div>
  );
}
