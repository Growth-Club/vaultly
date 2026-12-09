import Image from "next/image";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";

function GitHubMark({ size = 17 }: { size?: number }) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="currentColor" aria-hidden="true">
      <path d="M12 .7a11.3 11.3 0 0 0-3.6 22c.6.1.8-.2.8-.6v-2.2c-3.3.7-4-1.4-4-1.4-.5-1.4-1.3-1.8-1.3-1.8-1.1-.8.1-.8.1-.8 1.2.1 1.8 1.2 1.8 1.2 1.1 1.9 2.9 1.3 3.6 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2-.1-.3-.5-1.6.1-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0c2.3-1.5 3.3-1.2 3.3-1.2.6 1.6.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .4.2.7.8.6A11.3 11.3 0 0 0 12 .7Z" />
    </svg>
  );
}

export default function Nav() {
  return (
    <header className="site-header">
      <nav aria-label="Main navigation" className="site-nav frame">
        <Link className="wordmark" href="/">
          <Image src="/logo.svg" width={34} height={34} alt="" />
          <span>Vaultly</span>
          <span className="wordmark-tag">100% open source</span>
        </Link>
        <div className="nav-links">
          <Link href="/docs/">CLI</Link>
          <Link href="/self-hosted/">Platform</Link>
          <Link className="wide-link" href="/security/">Security</Link>
          <Link className="wide-link" href="/pricing/">Pricing</Link>
          <Link className="agents-link" href="/agents/">For agents</Link>
          <a className="nav-github" href="https://github.com/Growth-Club/vaultly" aria-label="Vaultly on GitHub">
            <GitHubMark />
            <span>GitHub</span>
          </a>
          <Link className="nav-cta" href="/docs/">
            Install
            <ArrowUpRight size={16} aria-hidden="true" />
          </Link>
        </div>
      </nav>
    </header>
  );
}
