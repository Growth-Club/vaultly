import Link from "next/link";
import Image from "next/image";

export default function Nav() {
  return (
    <header className="site-header">
      <nav aria-label="Main navigation" className="site-nav frame">
        <Link className="wordmark" href="/">
          <Image src="/logo.svg" width={32} height={32} alt="" />Vaultly
        </Link>
        <div className="nav-links">
          <Link href="/docs/">CLI</Link>
          <Link href="/self-hosted/">Platform</Link>
          <Link className="wide-link" href="/security/">Security</Link>
          <a className="source-link" href="https://github.com/Growth-Club/vaultly">GitHub</a>
        </div>
      </nav>
    </header>
  );
}
